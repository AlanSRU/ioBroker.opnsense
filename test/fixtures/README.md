# Test fixtures

`test-cert.pem` / `test-key.pem` are a self-signed certificate and its private key, generated only for the mock
OPNsense server used by the unit and integration tests (`CN=OPNsense-test`). They protect nothing and are not part of
the npm package. `data.ts` holds API responses captured from OPNsense 26.7.10p1 on a test VM, with MAC addresses,
the WAN network, host names and WireGuard keys replaced. The OpenVPN, IPsec, temperature, gateway-down and Kea
responses are synthetic, with field names taken from the OPNsense 26.7 source.
