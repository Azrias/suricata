# DNS over HTTP in Suricata

Suricata can inspect DNS questions and answers carried in **HTTP/2 bytes visible to the sensor**. The app-layer protocol is called `doh2`. A passive capture of ordinary HTTPS exposes TLS metadata but leaves the HTTP request and the DNS message encrypted. WinDivert and NFQUEUE can identify where packets cross the local host, which provides direction for the logger while the payload remains subject to TLS visibility. [Suricata TLS configuration](../doc/userguide/configuration/suricata-yaml.rst#L1980) · [DoH2 parser registration](../rust/src/http2/http2.rs#L1927)

## What goes over the wire

DNS over HTTPS (DoH) carries a binary DNS message in an HTTPS request. With GET, the DNS message is encoded as unpadded base64url in the `dns` query parameter. With POST, the message goes in the request body with media type `application/dns-message`. The response also carries a binary DNS message. HTTP status and DNS response code describe different outcomes. For example, an HTTP 200 response can carry a DNS NXDOMAIN answer. [RFC 8484, HTTP exchange](https://www.rfc-editor.org/rfc/rfc8484.html#section-4)

## How Suricata handles it

Both `app-layer.protocols.http2.enabled` and `app-layer.protocols.doh2.enabled` are enabled in the shipped YAML template. The same HTTP/2 parser tracks the HTTP stream and attempts to decode its inner DNS message. Successful decoding switches the flow's app-layer classification from `http2` to `doh2`. The original classification can still appear in EVE as `app_proto_orig: http2`. [Configuration](../suricata.yaml.in#L1036) · [HTTP/2 parser](../rust/src/http2/http2.rs#L1519) · [POST verification expectations](../suricata-verify/tests/dns-over-http2-post/test.yaml)

- **GET extraction in this checkout** expects `Accept: application/dns-message` and a request target starting with `/dns-query?dns=`. The decoder uses the standard unpadded base64 alphabet, while the RFC specifies base64url. GET requests can therefore miss the DNS extraction path if the encoded query contains `-` or `_` or the endpoint uses a different path. [Header processing](../rust/src/http2/http2.rs#L367) · [GET decoder](../rust/src/http2/parser.rs#L779) · [RFC 8484, DNS query](https://www.rfc-editor.org/rfc/rfc8484.html#section-4.1)
- **Body extraction** looks for `Content-Type: application/dns-message`, accumulates the decompressed bytes per direction up to 65,535 bytes, and invokes the DNS decoder on the completed body. [Header processing](../rust/src/http2/http2.rs#L367) · [Body limit](../rust/src/http2/http2.rs#L500) · [DNS decoding](../rust/src/http2/http2.rs#L619)
- **Rule matching** can use both HTTP and DNS buffers. For example, the upstream fixtures exercise `http.uri` and `dns.query` on `doh2`. The `app-layer-protocol:dns,exact` option narrows the match to ordinary DNS and excludes `doh2`. [Verification rules](../suricata-verify/tests/dns-over-http2/test.rules) · [App-layer protocol matching](../doc/userguide/rules/app-layer.rst#L56)

## What to expect in the logs

| What the capture contains | What Suricata can report |
| --- | --- |
| HTTP/2 with a recognized DNS message | EVE's `doh2` type can produce an event containing HTTP metadata and the decoded DNS data. It prefers the inner response when available and uses the request as a fallback. |
| HTTP/1.x from a backend connection after TLS termination | The HTTP logger can report the request. The inner DNS extraction described here is implemented in the HTTP/2 parser. |
| HTTPS on the external side of a TLS terminator | TLS metadata may be available. The HTTP request target, DNS question, and DNS answers remain encrypted at that capture point. |
| DoH over HTTP/3 or DNS over QUIC (DoQ) | Both use QUIC but encode DNS differently. DoH uses HTTP requests and DoQ carries DNS directly over QUIC streams. The QUIC parser in this checkout handles Initial packets and metadata. The `doh2` decoder is tied to HTTP/2. |

[EVE DoH2 logger](../src/output-json-dns.c#L283) · [DoH2 parser registration](../rust/src/http2/http2.rs#L1927) · [TLS inspection](../doc/userguide/configuration/suricata-yaml.rst#L2008) · [QUIC parser](../rust/src/quic/quic.rs#L355) · [RFC 9114, HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-1) · [RFC 9250, DoQ](https://www.rfc-editor.org/rfc/rfc9250.html#section-4)

The general OCSF output can emit HTTP Activity (4002) for the HTTP/2 stream and DNS Activity (4003) for its decoded query and response. The local-server HTTP-only mode emits the HTTP Activity event when the request goes to a server on the monitored host. [OCSF output guide](../doc/userguide/output/ocsf-output.rst) · [OCSF dispatch](../src/output-ocsf.c)
