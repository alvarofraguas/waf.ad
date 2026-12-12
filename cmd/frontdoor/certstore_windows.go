//go:build windows

package main

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows half of -cert-store. The certificate and its chain are read
// from the system certificate store; the private key is only ever a CNG
// handle, and NCryptSignHash signs inside the key storage provider. Nothing
// here exports a key, and the store is opened read-only.

var (
	modncrypt            = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptSignHash   = modncrypt.NewProc("NCryptSignHash")
	procNCryptFreeObject = modncrypt.NewProc("NCryptFreeObject")

	modhttpapi                        = windows.NewLazySystemDLL("httpapi.dll")
	procHttpInitialize                = modhttpapi.NewProc("HttpInitialize")
	procHttpQueryServiceConfiguration = modhttpapi.NewProc("HttpQueryServiceConfiguration")
)

const (
	bcryptPadPKCS1 = 0x00000002 // BCRYPT_PAD_PKCS1
	bcryptPadPSS   = 0x00000008 // BCRYPT_PAD_PSS
	ncryptSilent   = 0x00000040 // NCRYPT_SILENT_FLAG: never a prompt

	// CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL: build the chain from the stores
	// on this host; the front door fetches nothing.
	chainCacheOnly = 0x00000004

	httpInitializeConfig        = 0x00000002 // HTTP_INITIALIZE_CONFIG
	httpServiceConfigSSLCert    = 1          // HttpServiceConfigSSLCertInfo
	httpServiceConfigQueryExact = 0          // HttpServiceConfigQueryExact
)

// pkcs1PaddingInfo is BCRYPT_PKCS1_PADDING_INFO.
type pkcs1PaddingInfo struct {
	algID *uint16
}

// pssPaddingInfo is BCRYPT_PSS_PADDING_INFO.
type pssPaddingInfo struct {
	algID *uint16
	salt  uint32
}

// cngHashName is the CNG name of a hash.
func cngHashName(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA1:
		return "SHA1", nil
	case crypto.SHA256:
		return "SHA256", nil
	case crypto.SHA384:
		return "SHA384", nil
	case crypto.SHA512:
		return "SHA512", nil
	}
	return "", fmt.Errorf("certificate store key: no CNG name for hash %v", h)
}

// paddingInfo turns a padding into the pointer and flags of NCryptSignHash.
// The returned pointer keeps what it points to alive.
func paddingInfo(pad padding) (unsafe.Pointer, uint32, error) {
	var algID *uint16
	if pad.hash != 0 {
		name, err := cngHashName(pad.hash)
		if err != nil {
			return nil, 0, err
		}
		if algID, err = windows.UTF16PtrFromString(name); err != nil {
			return nil, 0, err
		}
	}
	switch pad.kind {
	case padNone:
		return nil, 0, nil
	case padPKCS1:
		return unsafe.Pointer(&pkcs1PaddingInfo{algID: algID}), bcryptPadPKCS1, nil
	case padPSS:
		if algID == nil || pad.salt < 0 {
			return nil, 0, errors.New("certificate store key: a PSS signature needs a hash and a salt length")
		}
		return unsafe.Pointer(&pssPaddingInfo{algID: algID, salt: uint32(pad.salt)}), bcryptPadPSS, nil
	}
	return nil, 0, fmt.Errorf("certificate store key: unknown padding %d", pad.kind)
}

// ncryptKey is a CNG key handle. The key stays in its storage provider.
type ncryptKey struct {
	handle windows.Handle
}

// newNCryptKey owns the handle: it is freed when the last certificate that
// uses it is no longer referenced, so a handshake in progress never signs
// with a freed handle.
func newNCryptKey(handle windows.Handle) *ncryptKey {
	k := &ncryptKey{handle: handle}
	runtime.SetFinalizer(k, func(k *ncryptKey) { procNCryptFreeObject.Call(uintptr(k.handle)) })
	return k
}

// acquiredKey takes the key handle Windows gave for a certificate. The
// handle must be the caller's to free: a handle Windows keeps for itself
// belongs to the certificate context and is gone when that context is
// freed, while the key is used for as long as the certificate is served.
// With the flags find passes Windows always hands the handle over; any
// other answer is refused rather than signed with.
func acquiredKey(handle windows.Handle, callerFrees bool) (storeKey, error) {
	if !callerFrees {
		return nil, errors.New("Windows kept the key handle with the certificate; the front door does not sign with a handle it does not own")
	}
	return newNCryptKey(handle), nil
}

func (k *ncryptKey) sign(digest []byte, pad padding) ([]byte, error) {
	if len(digest) == 0 {
		return nil, errors.New("certificate store key: empty digest")
	}
	info, flags, err := paddingInfo(pad)
	if err != nil {
		return nil, err
	}
	flags |= ncryptSilent
	defer runtime.KeepAlive(k)
	var size uint32
	status, _, _ := procNCryptSignHash.Call(uintptr(k.handle), uintptr(info),
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		0, 0, uintptr(unsafe.Pointer(&size)), uintptr(flags))
	if status != 0 {
		return nil, fmt.Errorf("NCryptSignHash: %w", windows.Errno(status))
	}
	if size == 0 || size > 8192 {
		return nil, fmt.Errorf("NCryptSignHash: a signature of %d bytes", size)
	}
	sig := make([]byte, size)
	status, _, _ = procNCryptSignHash.Call(uintptr(k.handle), uintptr(info),
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&size)), uintptr(flags))
	if status != 0 {
		return nil, fmt.Errorf("NCryptSignHash: %w", windows.Errno(status))
	}
	if int(size) > len(sig) {
		return nil, errors.New("NCryptSignHash: the signature grew between two calls")
	}
	return sig[:size], nil
}

// systemStore is one system certificate store, opened read-only for each
// lookup so a certificate installed later is seen.
type systemStore struct {
	name storeName
}

func (s systemStore) find(t thumbprint) ([][]byte, storeKey, error) {
	name, err := windows.UTF16PtrFromString(s.name.name)
	if err != nil {
		return nil, nil, err
	}
	flags := uint32(windows.CERT_STORE_READONLY_FLAG | windows.CERT_STORE_OPEN_EXISTING_FLAG)
	if s.name.machine {
		flags |= windows.CERT_SYSTEM_STORE_LOCAL_MACHINE
	} else {
		flags |= windows.CERT_SYSTEM_STORE_CURRENT_USER
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, flags, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate store %s: %w", s.name.name, err)
	}
	defer windows.CertCloseStore(store, 0)

	blob := windows.CryptHashBlob{Size: uint32(len(t)), Data: &t[0]}
	ctx, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0, windows.CERT_FIND_SHA1_HASH, unsafe.Pointer(&blob), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate %s is not in store %s: %w", t, s.name.name, err)
	}
	defer windows.CertFreeCertificateContext(ctx)
	chain := [][]byte{bytes.Clone(unsafe.Slice(ctx.EncodedCert, ctx.Length))}

	// Only a CNG handle is accepted, and never with a prompt. A key of an
	// old provider is reached through the same interface by Windows.
	var handle windows.Handle
	var spec uint32
	var callerFrees bool
	err = windows.CryptAcquireCertificatePrivateKey(ctx,
		windows.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG|windows.CRYPT_ACQUIRE_SILENT_FLAG, nil, &handle, &spec, &callerFrees)
	if err != nil {
		return nil, nil, fmt.Errorf("the key of certificate %s cannot be opened by this account: %w", t, err)
	}
	key, err := acquiredKey(handle, callerFrees)
	if err != nil {
		return nil, nil, fmt.Errorf("the key of certificate %s: %w", t, err)
	}

	// The issuers the stores of this host know, without the root.
	para := windows.CertChainPara{}
	para.Size = uint32(unsafe.Sizeof(para))
	var cc *windows.CertChainContext
	if err := windows.CertGetCertificateChain(0, ctx, nil, ctx.Store, &para, chainCacheOnly, 0, &cc); err == nil {
		defer windows.CertFreeCertificateChain(cc)
		if cc.ChainCount > 0 && cc.Chains != nil && *cc.Chains != nil {
			simple := *cc.Chains
			elements := unsafe.Slice(simple.Elements, simple.NumElements)
			for i, element := range elements {
				if i == 0 || element == nil || element.CertContext == nil {
					continue
				}
				der := bytes.Clone(unsafe.Slice(element.CertContext.EncodedCert, element.CertContext.Length))
				if i == len(elements)-1 && selfIssued(der) {
					break
				}
				chain = append(chain, der)
			}
		}
	}
	return chain, key, nil
}

// sslQuery is HTTP_SERVICE_CONFIG_SSL_QUERY for an address and port.
type sslQuery struct {
	queryDesc uint32
	ipPort    unsafe.Pointer
	token     uint32
}

// sslSet is the start of HTTP_SERVICE_CONFIG_SSL_SET: the key, then the
// first fields of HTTP_SERVICE_CONFIG_SSL_PARAM.
type sslSet struct {
	ipPort     unsafe.Pointer
	hashLength uint32
	hash       *byte
	appID      windows.GUID
	storeName  *uint16
}

var httpInitialize = sync.OnceValue(func() error {
	// HTTPAPI_VERSION_1 is {1, 0}, passed by value.
	if status, _, _ := procHttpInitialize.Call(1, httpInitializeConfig, 0); status != 0 {
		return fmt.Errorf("HttpInitialize: %w", windows.Errno(status))
	}
	return nil
})

// bindingThumbprint asks HTTP.sys which certificate the site's binding at
// addr names. It only reads the configuration.
func bindingThumbprint(addr netip.AddrPort, store string) (thumbprint, error) {
	var t thumbprint
	if err := httpInitialize(); err != nil {
		return t, err
	}
	port := addr.Port()
	query := sslQuery{queryDesc: httpServiceConfigQueryExact}
	var sa4 windows.RawSockaddrInet4
	var sa6 windows.RawSockaddrInet6
	if addr.Addr().Is4() {
		sa4 = windows.RawSockaddrInet4{Family: windows.AF_INET, Port: port<<8 | port>>8, Addr: addr.Addr().As4()}
		query.ipPort = unsafe.Pointer(&sa4)
	} else {
		sa6 = windows.RawSockaddrInet6{Family: windows.AF_INET6, Port: port<<8 | port>>8, Addr: addr.Addr().As16()}
		query.ipPort = unsafe.Pointer(&sa6)
	}
	// The reply holds pointers into itself; 8-byte words keep it aligned.
	buf := make([]uint64, 256)
	for range 2 {
		var returned uint32
		status, _, _ := procHttpQueryServiceConfiguration.Call(0, httpServiceConfigSSLCert,
			uintptr(unsafe.Pointer(&query)), unsafe.Sizeof(query),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*8), uintptr(unsafe.Pointer(&returned)), 0)
		if windows.Errno(status) == windows.ERROR_INSUFFICIENT_BUFFER && int(returned) > len(buf)*8 && returned < 1<<20 {
			buf = make([]uint64, (returned+7)/8)
			continue
		}
		if status != 0 {
			return t, fmt.Errorf("no certificate binding at %s: %w", addr, windows.Errno(status))
		}
		set := (*sslSet)(unsafe.Pointer(&buf[0]))
		if set.hash == nil || int(set.hashLength) != len(t) {
			return t, fmt.Errorf("the certificate binding at %s names no SHA-1 thumbprint", addr)
		}
		// An empty store name is "MY".
		bound := "MY"
		if set.storeName != nil {
			bound = windows.UTF16PtrToString(set.storeName)
		}
		if !strings.EqualFold(bound, store) {
			return t, fmt.Errorf("the certificate binding at %s is in store %s, not %s", addr, bound, store)
		}
		copy(t[:], unsafe.Slice(set.hash, len(t)))
		runtime.KeepAlive(buf)
		return t, nil
	}
	return t, fmt.Errorf("the certificate binding at %s could not be read", addr)
}

// openCertStore returns the store of -cert-store and, for a machine store
// and a web server on an address and port, the reader of the site's binding
// there: after the binding move the site's certificate binding is on the
// -backend address.
func openCertStore(name storeName, backend string) (certStore, func() (thumbprint, error), error) {
	store := systemStore{name: name}
	addr, err := netip.ParseAddrPort(backend)
	if err != nil || !name.machine {
		return store, nil, nil
	}
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	return store, func() (thumbprint, error) { return bindingThumbprint(addr, name.name) }, nil
}
