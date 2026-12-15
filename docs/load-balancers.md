# Behind a load balancer or a content network

The front door counts, limits and refuses by source address. Behind a
balancer every connection comes from the balancer, so the front door has to
be told which addresses are balancers and how the balancer says who the
client is. That is the pack's `trusted_hops` list, plus one flag for a
balancer that passes TCP through.

Without `trusted_hops`, every visitor is counted as the balancer: the
per-source limits apply to all of them together, and a block of one source
does nothing.

## What `trusted_hops` does

`trusted_hops` is a list of address ranges in the site part of the pack. For
a connection from one of them:

- the source of each request is the last address of `X-Forwarded-For` that
  is not itself a trusted hop;
- the hop's own addresses are not held to the per-source connection and
  request limits, so its health checks and its connection pool are not
  refused;
- the connection may stay idle for `hop-idle-seconds` (default 120);
- a source refused by `block_ip` is answered 403 on its request, since it
  shares the hop's connection;
- on a host where the front door sets `X-Forwarded-For` for the site
  (`-forward-header`, the default on Windows), the hop's
  `X-Forwarded-Proto` and `X-Forwarded-Port` are passed on to the site.

A forwarding header from any other peer is ignored, as before.

List only addresses that are the balancer. An address range a visitor can
connect from lets that visitor choose the source it is counted under.

## AWS Application Load Balancer

- `trusted_hops`: the CIDR ranges of the subnets the balancer is in. Its
  nodes connect from private addresses in those subnets.
- `hop-idle-seconds`: above the balancer's idle timeout. The balancer's
  default is 60 seconds and the front door's is 120, so the default fits.
  If you raise the balancer's timeout, raise the threshold above it.
- Target group protocol: HTTP or HTTPS, as the front door listens. For an
  HTTP/2 target group without TLS, start the front door with `-h2c`.
- Health check: any path of the site that answers 200. It arrives from a
  trusted hop and is not rate limited.
- Security group of the host: allow the listener port from the balancer's
  security group only.

A site that redirects to HTTPS by reading `X-Forwarded-Proto` keeps working:
the balancer's value reaches it.

## AWS Network Load Balancer

Two ways, and the first needs nothing:

- **Client IP preservation on** (the default for instance targets). The
  connection arrives with the client's own address. Do not list the balancer
  in `trusted_hops` and do not set `-proxy-protocol`.
- **Proxy protocol v2 on** (target group attribute), for IP targets or
  where preservation is off. Start the front door with `-proxy-protocol` and
  list the balancer's subnet ranges in `trusted_hops`. Every connection must
  then start with the header, so do not also reach the port directly: a
  connection without a header is closed. The balancer's health checks carry
  a header and pass.

With a TLS listener on the balancer the front door receives plain HTTP after
the header; with a TCP listener it serves TLS itself, after the header.

## Cloudflare

- `trusted_hops`: Cloudflare's published address ranges, IPv4 and IPv6
  (`https://www.cloudflare.com/ips/`). Check the list when you sign a new
  pack; it changes rarely.
- Cloudflare adds the visitor to `X-Forwarded-For`, which is what the front
  door reads. `CF-Connecting-IP` is not read and is not passed to the site
  where the front door sets the forwarding header; the site gets the same
  address in `X-Forwarded-For`.
- Restrict the host's firewall to Cloudflare's ranges, or use Cloudflare's
  authenticated origin pulls at the web server. An origin that anyone can
  reach directly is not protected by what Cloudflare filters.
- `hop-idle-seconds`: Cloudflare keeps origin connections for up to 900
  seconds and opens a new one when the origin closed it, so the default is
  enough.

Cloudflare in front of an AWS balancer: list both in `trusted_hops`. The
source is then the last address of `X-Forwarded-For` that is neither.

## Other proxies

Anything that appends the client to `X-Forwarded-For` (nginx, HAProxy in
HTTP mode, Azure Application Gateway, Google Cloud load balancing) works the
way the Application Load Balancer does. HAProxy in TCP mode with
`send-proxy` or `send-proxy-v2` works the way the Network Load Balancer with
proxy protocol does.
