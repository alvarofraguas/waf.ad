//go:build windows

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These tests run on Windows only. They sign with an ephemeral CNG key: it
// has no name, is never written to a key store, and only its public half is
// exported, to check the signatures. No certificate store is opened.

var (
	procNCryptOpenStorageProvider = modncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersistedKey  = modncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptSetProperty         = modncrypt.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey         = modncrypt.NewProc("NCryptFinalizeKey")
	procNCryptExportKey           = modncrypt.NewProc("NCryptExportKey")
)

func utf16(t *testing.T, s string) *uint16 {
	t.Helper()
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ephemeralKey makes a CNG key with no name and returns it with its public
// blob.
func ephemeralKey(t *testing.T, algorithm string, bits uint32, blobType string) (*ncryptKey, []byte) {
	t.Helper()
	var provider, handle windows.Handle
	status, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&provider)),
		uintptr(unsafe.Pointer(utf16(t, "Microsoft Software Key Storage Provider"))), 0)
	if status != 0 {
		t.Fatalf("NCryptOpenStorageProvider: %v", windows.Errno(status))
	}
	t.Cleanup(func() { procNCryptFreeObject.Call(uintptr(provider)) })
	// A nil key name: the key is not persisted.
	status, _, _ = procNCryptCreatePersistedKey.Call(uintptr(provider), uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(utf16(t, algorithm))), 0, 0, 0)
	if status != 0 {
		t.Fatalf("NCryptCreatePersistedKey %s: %v", algorithm, windows.Errno(status))
	}
	key := newNCryptKey(handle)
	if bits != 0 {
		status, _, _ = procNCryptSetProperty.Call(uintptr(handle), uintptr(unsafe.Pointer(utf16(t, "Length"))),
			uintptr(unsafe.Pointer(&bits)), unsafe.Sizeof(bits), 0)
		if status != 0 {
			t.Fatalf("NCryptSetProperty Length: %v", windows.Errno(status))
		}
	}
	if status, _, _ = procNCryptFinalizeKey.Call(uintptr(handle), 0); status != 0 {
		t.Fatalf("NCryptFinalizeKey: %v", windows.Errno(status))
	}
	blobName := utf16(t, blobType)
	var size uint32
	status, _, _ = procNCryptExportKey.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(blobName)), 0, 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	if status != 0 || size == 0 {
		t.Fatalf("NCryptExportKey %s size: %v", blobType, windows.Errno(status))
	}
	blob := make([]byte, size)
	status, _, _ = procNCryptExportKey.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(blobName)), 0,
		uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), uintptr(unsafe.Pointer(&size)), 0)
	if status != 0 {
		t.Fatalf("NCryptExportKey %s: %v", blobType, windows.Errno(status))
	}
	return key, blob[:size]
}

func TestNCryptSignerRSA(t *testing.T) {
	key, blob := ephemeralKey(t, "RSA", 2048, "RSAPUBLICBLOB")
	// BCRYPT_RSAKEY_BLOB: six 32-bit fields, then the exponent and modulus.
	if len(blob) < 24 {
		t.Fatalf("public blob of %d bytes", len(blob))
	}
	expLen, modLen := int(binary.LittleEndian.Uint32(blob[8:])), int(binary.LittleEndian.Uint32(blob[12:]))
	if len(blob) < 24+expLen+modLen {
		t.Fatalf("public blob of %d bytes for %d+%d", len(blob), expLen, modLen)
	}
	pub := &rsa.PublicKey{
		E: int(new(big.Int).SetBytes(blob[24 : 24+expLen]).Int64()),
		N: new(big.Int).SetBytes(blob[24+expLen : 24+expLen+modLen]),
	}
	var signer crypto.Signer = &storeSigner{pub: pub, key: key}
	digest := sha256.Sum256([]byte("fixture"))

	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatal("PKCS1:", err)
	}
	old := make([]byte, 36)
	if sig, err = signer.Sign(rand.Reader, old, crypto.MD5SHA1); err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.MD5SHA1, old, sig); err != nil {
		t.Fatal("PKCS1 without a digest prefix:", err)
	}
	for _, salt := range []int{rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto} {
		opts := &rsa.PSSOptions{SaltLength: salt, Hash: crypto.SHA256}
		if sig, err = signer.Sign(rand.Reader, digest[:], opts); err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, opts); err != nil {
			t.Fatalf("PSS salt %d: %v", salt, err)
		}
	}
}

func TestNCryptSignerECDSA(t *testing.T) {
	key, blob := ephemeralKey(t, "ECDSA_P256", 0, "ECCPUBLICBLOB")
	// BCRYPT_ECCKEY_BLOB: magic, key length, then X and Y.
	if len(blob) < 8 {
		t.Fatalf("public blob of %d bytes", len(blob))
	}
	n := int(binary.LittleEndian.Uint32(blob[4:]))
	if n != 32 || len(blob) < 8+2*n {
		t.Fatalf("public blob of %d bytes, key length %d", len(blob), n)
	}
	point := append([]byte{4}, blob[8:8+2*n]...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	var signer crypto.Signer = &storeSigner{pub: pub, key: key}
	digest := sha256.Sum256([]byte("fixture"))
	for range 16 {
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("the signature does not verify")
		}
	}
}

func TestPaddingInfo(t *testing.T) {
	if info, flags, err := paddingInfo(padding{}); err != nil || info != nil || flags != 0 {
		t.Fatalf("no padding: %v %x %v", info, flags, err)
	}
	info, flags, err := paddingInfo(padding{kind: padPKCS1, hash: crypto.SHA384})
	if err != nil || flags != bcryptPadPKCS1 || windows.UTF16PtrToString((*pkcs1PaddingInfo)(info).algID) != "SHA384" {
		t.Fatalf("PKCS1: %x %v", flags, err)
	}
	info, flags, err = paddingInfo(padding{kind: padPKCS1})
	if err != nil || flags != bcryptPadPKCS1 || (*pkcs1PaddingInfo)(info).algID != nil {
		t.Fatalf("PKCS1 without a digest prefix: %x %v", flags, err)
	}
	info, flags, err = paddingInfo(padding{kind: padPSS, hash: crypto.SHA256, salt: 32})
	pss := (*pssPaddingInfo)(info)
	if err != nil || flags != bcryptPadPSS || windows.UTF16PtrToString(pss.algID) != "SHA256" || pss.salt != 32 {
		t.Fatalf("PSS: %x %v", flags, err)
	}
	if _, _, err := paddingInfo(padding{kind: padPSS}); err == nil {
		t.Fatal("PSS without a hash was accepted")
	}
	if _, _, err := paddingInfo(padding{kind: padPKCS1, hash: crypto.MD5}); err == nil || !strings.Contains(err.Error(), "no CNG name") {
		t.Fatalf("MD5: %v", err)
	}
}

// A certificate that is not there is an error, not a panic, and nothing is
// written: the store is opened read-only.
func TestSystemStoreMissingCertificate(t *testing.T) {
	store, _, err := openCertStore(storeName{name: "My"}, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.find(thumbprint{}); err == nil {
		t.Fatal("the all-zero thumbprint was found")
	}
}

// A key handle Windows did not hand over is not signed with: it would be
// freed with the certificate context while the key is still in use.
func TestAcquiredKeyMustBeOwned(t *testing.T) {
	if key, err := acquiredKey(windows.Handle(1), false); err == nil || key != nil {
		t.Fatalf("a handle the front door does not own was taken: %v, %v", key, err)
	}
	owned, _ := ephemeralKey(t, "ECDSA_P256", 0, "ECCPUBLICBLOB")
	key, err := acquiredKey(owned.handle, true)
	if err != nil || key == nil {
		t.Fatalf("an owned handle: %v, %v", key, err)
	}
	// The ephemeral key frees the handle; this second owner must not.
	runtime.SetFinalizer(key.(*ncryptKey), nil)
}
