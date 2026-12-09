![Logo Light](./apps/echoserver-light.png#gh-light-mode-only)
![Logo Dark](./apps/echoserver-dark.png#gh-dark-mode-only)

Echoserver is a simple HTTP server that listens on incoming requests and echoes back
information about the request. It is inspired by the
[echoserver](https://github.com/kubernetes-sigs/ingress-controller-conformance/tree/master/images/echoserver)
from the
[ingress-controller-conformance](https://github.com/kubernetes-sigs/ingress-controller-conformance)
project. Additionally, the server can be used to test authentication and
authorization features in ingress controllers by providing browser based clients that make
requests to the echoserver.
See also [echoclient](https://github.com/tsaarni/echoclient) project, a programmable HTTP load testing library.

## Usage

To run the server locally it can be installed or run directly using following commands:

```sh
go install github.com/tsaarni/echoserver@latest # Install the binary.
go run github.com/tsaarni/echoserver@latest     # Run the server without installing.
```

Echoserver is also available as a container image:

```
ghcr.io/tsaarni/echoserver:latest
```

Echoserver can be configured either using command line arguments or environment variables.
Command line arguments take precedence over environment variables.
Following table lists the available configuration options:

| Command line     | Variable        | Description                                                                                                            | Default |
| ---------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------- | ------- |
| `-http-addr`     | `HTTP_ADDR`     | Address to bind the HTTP server socket.                                                                                | `:8080` |
| `-https-addr`    | `HTTPS_ADDR`    | Address to bind the HTTPS server socket.                                                                               | `:8443` |
| `-tls-cert-file` | `TLS_CERT_FILE` | Path to TLS certificate file.                                                                                          |         |
| `-tls-key-file`  | `TLS_KEY_FILE`  | Path to TLS key file.                                                                                                  |         |
| `-serve`         | `SERVE`         | Serve static files (e.g. `/static/=/var/www`) or a single file (e.g. `/robots.txt=/etc/robots.txt`). Flag is repeatable. Env var is space-separated. |         |
|                  | `ENV_*`         | List of environment variables to be included in the `env` field of the JSON response and accessible in HTML templates. |         |
| `-live`          |                 | Serve static files directly from the `./apps` directory instead of using bundled files in the binary.                  | `false` |
|                  | `SSLKEYLOGFILE` | Path to write the TLS master secret log file to. See [Wireshark documentation][1] for more information.                |         |
| `-log-level`     | `LOG_LEVEL`     | Log level. Possible values are `debug`, `info`, `warn`, and `error`.                                                   | `debug` |

[1]: https://wiki.wireshark.org/TLS#tls-decryption

The certificate and key files will be loaded from the filesystem every time a request is made to the server, so it is possible to update the certificate and
key files without restarting the server.
Client can provide an optional client certificate when making HTTPS requests to the server.

### API

Example commands in the descriptions are given using the [HTTPie](https://httpie.io/) tool.

The gRPC endpoint examples are given using the [`grpcurl`](https://github.com/fullstorydev/grpcurl) tool.

#### <code>/{path}</code> - Returns request details in JSON format.

<details>

##### Parameters

| Name            | Description                                                                                      | Default            |
| --------------- | ------------------------------------------------------------------------------------------------ | ------------------ |
| `compress`      | Compress the response with `gzip`, `br` or `zstd`. Comma-separated list, in order of preference. |                    |
| `compress-mode` | `negotiate`: choose based on `Accept-Encoding`. `force`: always use the first encoding.          | `negotiate`        |
| `content-type`  | Set the response `Content-Type`.                                                                 | `application/json` |

In `negotiate` mode, the encoding the client prefers is used, or the first one in `compress` on a tie.
If the client accepts none of them, the response is not compressed.

##### Responses

| Status          | Description                     |
| --------------- | ------------------------------- |
| 200 OK          | Request details in JSON format. |
| 400 Bad Request | Invalid parameter.              |

Following fields is included in the response:

- `content_length`: Length of the request body.
- `env`: Environment variables provided in the configuration.
- `headers`: Request headers.
- `host`: Host and port of the server.
- `method`: HTTP method of the request.
- `url`: Request URL.
- `proto`: HTTP protocol version.
- `remote`: Remote address of the client.
- `env`: Variables from the process environment that match the `ENV_*` prefix.
- `tls`: TLS details if the request was made over HTTPS.
  - `alpn_negotiated_protocol`: Application Layer Protocol Negotiation protocol.
  - `cipher_suite`: Cipher suite used in the connection.
  - `peer_certificates`: Peer certificates in PEM format if the client provided a certificate.
  - `peer_certificates_decoded`: Decoded peer certificate details if the client provided a certificate.
    - `subject`: Subject of the certificate.
    - `issuer`: Issuer of the certificate.
    - `serial_number`: Serial number of the certificate.
    - `not_before`: Not before date of the certificate.
    - `not_after`: Not after date of the certificate.
  - `version`: TLS version.
  - `server_name`: Server name indicated by the client (SNI).
  - `key_exchange`: Key exchange mechanism.
- `query`: Query parameters of the request if the URL contains a query string.
- `form`: Form parameters of the request body, if the content type is `application/x-www-form-urlencoded`.
- `cookies`: Cookies in the request if the request had a `Cookie` header.
- `body`: Request body.
- `jwt`: JWT claims if the request had JWT in the `Authorization` header.
  - `header`: JWT header.
  - `claims`: JWT claims.
    - If the `claims` field contains `iat` or `exp` claims, they are converted to human-readable format and added as `iat_date` and `exp_date` fields (these fields are added by the server and are not part of the original token).
- `basic_auth`: Basic authentication credentials if the request had `Authorization` header with `Basic` scheme.
  - `username`: Username.
  - `password`: Password.

##### Example

```console
$ http --cert test/testdata/certs/client.pem --cert-key test/testdata/certs/client-key.pem --verify test/testdata/certs/ca.pem https://localhost:8443/foobar
```

```json
{
  "content_length": 0,
  "headers": {
    "Accept": ["*/*"],
    "Accept-Encoding": ["gzip, deflate, br"],
    "Connection": ["keep-alive"],
    "User-Agent": ["HTTPie/3.2.2"]
  },
  "host": "localhost:8443",
  "method": "GET",
  "proto": "HTTP/1.1",
  "remote": "127.0.0.1:35248",
  "tls": {
    "alpn_negotiated_protocol": "http/1.1",
    "cipher_suite": "TLS_AES_128_GCM_SHA256",
    "key_exchange": "X25519",
    "peer_certificates": "-----BEGIN CERTIFICATE-----\nMIIBRTCB7aADAgECAggYXbRNl099CjAKBggqhkjOPQQDAjANMQswCQYDVQQDEwJj\nYTAeFw0yNTA4MjEwNjI3NTVaFw0yNjA4MjEwNjI3NTVaMBExDzANBgNVBAMTBmNs\naWVudDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPhO4qIu71Cm5Ox5U5Pb6Og2\n4EMh/lWU4+OGDBkHIRXtyKTZCXzH5a1vQ0TO1jq6sjShZR8ihDYXRuPfcNVefj6j\nMzAxMA4GA1UdDwEB/wQEAwIFoDAfBgNVHSMEGDAWgBQGgzaN2tRzErVZCEe7Ucju\nTY5XBzAKBggqhkjOPQQDAgNHADBEAiB+Oc4DPody43cZ0e+MY7F63DnIPM5xtgwR\nG6IYdhXiAwIgYxOlBxxupGDvvhXyS7IV8KadGD8LVm8G059OJC9vIG0=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBUTCB+KADAgECAggYXbRNlzUisDAKBggqhkjOPQQDAjANMQswCQYDVQQDEwJj\nYTAeFw0yNTA4MjEwNjI3NTVaFw0yNjA4MjEwNjI3NTVaMA0xCzAJBgNVBAMTAmNh\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFWG+fC3bE4X0oOHIGbH0d1VY1vQc\nDeu/ey1+bCXTsyFLld8rwk5KDjPGI+QGlL5lnEVYWZUQ8QQLYQLhK//uKKNCMEAw\nDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFAaDNo3a\n1HMStVkIR7tRyO5NjlcHMAoGCCqGSM49BAMCA0gAMEUCIAJLtjBdGvDYO18xZ2wI\nJYyzoxN8K4I5VodVwuF/4J5cAiEAmMeY8VbFFKBRLJhnd2wPHaK3pbbMozJ99nSC\nI2xUCvs=\n-----END CERTIFICATE-----\n",
    "peer_certificates_decoded": [
      {
        "issuer": "CN=ca",
        "not_after": "2026-08-21T06:27:55Z",
        "not_before": "2025-08-21T06:27:55Z",
        "serial_number": "1755757675088411914",
        "subject": "CN=client"
      },
      {
        "issuer": "CN=ca",
        "not_after": "2026-08-21T06:27:55Z",
        "not_before": "2025-08-21T06:27:55Z",
        "serial_number": "1755757675086684848",
        "subject": "CN=ca"
      }
    ],
    "server_name": "localhost",
    "version": "TLS 1.3"
  },
  "url": "/foobar"
}
```

Compress with Brotli or gzip, preferring Brotli:

```console
$ http http://localhost:8080/foobar?compress=br,gzip Accept-Encoding:gzip,br
```

Always compress with gzip, and set content type to CSV:

```console
$ http http://localhost:8080/foobar?compress=gzip\&compress-mode=force\&content-type=text/csv
```

</details>

#### <code>/status</code> - Responds with the provided HTTP status code.

<details>

##### Description

By default, this endpoint returns an HTTP 200 OK status code.
You can modify the status code using the `set` query parameter.
The server will persist the updated status code, and subsequent requests to `/status` will return the new status code until it is changed again.

##### Parameters

| Name | Description                            |
| ---- | -------------------------------------- |
| set  | HTTP status code to persist (integer). |

##### Responses

| Status | Description                     |
| ------ | ------------------------------- |
| code   | Request details in JSON format. |

`code` is the HTTP status code set by the `set` query parameter or `200 OK` by default.
Body contains the request details in JSON format as described in the `/*` endpoint.

##### Example

```console
$ http GET http://localhost:8080/status
```

```http
HTTP/1.1 200 OK
Content-Length: 0
Date: Fri, 29 Nov 2024 06:24:46 GMT

... Request details in JSON format ...
```

```console
$ http GET http://localhost:8080/status?set=503
```

```http
HTTP/1.1 503 Service Unavailable
Content-Length: 0
Date: Sun, 19 Oct 2025 18:05:20 GMT

... Request details in JSON format ...
```

</details>

#### <code>/status/{code}</code>

Returns the specified HTTP status code.

<details>

##### Parameters

| Status | Description                     |
| ------ | ------------------------------- |
| code   | Request details in JSON format. |

`code` is the HTTP status code specified in the URL path.
Body contains the request details in JSON format as described in the `/*` endpoint.

Optionally, you can include additional HTTP headers in the response by providing a JSON object in the body or using a query string.

##### Example

```sh
$ http POST http://localhost:8080/status/301 Location=http://localhost/bar
```

Body of the request

```json
{
  "Location": "http://localhost/bar"
}
```

Response:

```http
HTTP/1.1 301 Moved Permanently
Content-Length: 0
Date: Fri, 29 Nov 2024 06:10:25 GMT
Location: http://localhost/bar

... Request details in JSON format ...
```

```sh
$ http "http://localhost:8080/status/200?Set-Cookie=foo%3Dbar&Set-Cookie=hello%3Dworld"
```

Response:

```http
HTTP/1.1 200 OK
Content-Length: 0
Date: Sun, 15 Dec 2024 12:00:06 GMT
Set-Cookie: foo=bar
Set-Cookie: hello=world

... Request details in JSON format ...
```

</details>

#### <code>/sse</code> - Server-Sent Events (SSE) endpoint that sends a message every second.

<details>

##### Responses

| Status | Description            |
| ------ | ---------------------- |
| 200 OK | Server is operational. |

##### Example

Server will respond with `Content-Type: text/event-stream` with the following content:

```sh
$ http http://localhost:8080/sse
```

```http
HTTP/1.1 200 OK
Cache-Control: no-cache
Connection: keep-alive
Content-Type: text/event-stream
Date: Wed, 19 Feb 2025 10:10:15 GMT
Transfer-Encoding: chunked

data: { "counter": "1", "timestamp": "2025-02-19T12:10:15+02:00" }

data: { "counter": "2", "timestamp": "2025-02-19T12:10:16+02:00" }
...
```

</details>

#### <code>/websocket</code> - WebSocket endpoint that sends a text frame every second.

#### <code>/upload</code> - File upload.

<details>

##### Description

Accepts POST requests with bodies of any size.
Responds with the total number of bytes received, rather than request details.

##### Parameters

| Name     | Description                                                                         | Default |
| -------- | ----------------------------------------------------------------------------------- | ------- |
| throttle | Throttle the upload speed to bytes/sec (integer with optional suffix "K", "M", "G") |         |

##### Responses

| Status | Description                 |
| ------ | --------------------------- |
| 200 OK | Uploaded bytes JSON format. |

Following fields is included in the response:

- `bytes_uploaded`: Length of the request body.

##### Example

```sh
$ dd if=/dev/zero bs=10M count=1 | http POST http://localhost:8080/upload
```

```http
HTTP/1.1 200 OK
content-length: 26
content-type: application/json
date: Thu, 21 Aug 2025 12:27:06 GMT
server: envoy
x-envoy-upstream-service-time: 0

{
    "bytes_uploaded": 1048576
}
```

To upload a file, while throttling the upload speed to 1MB/s at the server side:

```sh
$ dd if=/dev/zero bs=10M count=1 | http http://localhost:8080/upload?throttle=1M
```

</details>

#### <code>/download</code> - File download.

<details>

##### Description

Accepts GET requests and responds with a binary stream of bytes.
The number of bytes can be specified with the `bytes` query parameter.
The default size for the download is 1MB.
The response body consists of a repeating pattern of bytes 0..255.

##### Parameters

| Name            | Description                                                                                      | Default                    |
| --------------- | ------------------------------------------------------------------------------------------------ | -------------------------- |
| `bytes`         | Number of bytes to download (integer)                                                            | 1048576                    |
| `throttle`      | Throttle the download speed to bytes/sec (integer with optional suffix "K", "M", "G")            |                            |
| `compress`      | Compress the response with `gzip`, `br` or `zstd`. Comma-separated list, in order of preference. |                            |
| `compress-mode` | `negotiate`: choose based on `Accept-Encoding`. `force`: always use the first encoding.          | `negotiate`                |
| `content-type`  | Set the response `Content-Type`.                                                                 | `application/octet-stream` |

In `negotiate` mode, the encoding the client prefers is used, or the first one in `compress` on a tie.
If the client accepts none of them, the response is not compressed.
`bytes` and `throttle` refer to the size before compression.

##### Responses

| Status          | Description                |
| --------------- | -------------------------- |
| 200 OK          | File download in progress. |
| 400 Bad Request | Invalid parameter.         |

##### Example

Download the default 1MB file:

```sh
$ http --download http://localhost:8080/download --output download.bin
```

Response headers:

```http
HTTP/1.1 200 OK
content-length: 1048576
content-type: application/octet-stream
date: Thu, 21 Aug 2025 16:37:15 GMT
server: envoy
x-envoy-upstream-service-time: 0
```

Download a 10-byte file:

```sh
$ http --download http://localhost:8080/download?bytes=10 --output download.bin
```

Download a 10MB file while throttling the upload speed to 1MB/s at the server side:

```sh
$ http --download http://localhost:8080/download?bytes=10M\&throttle=1M --output download.bin
```

Download 10MB compressed with zstd, as `text/plain`:

```sh
$ curl -H "Accept-Encoding: zstd" -o download.bin.zst "http://localhost:8080/download?bytes=10M&compress=zstd&content-type=text/plain"
```

</details>

#### <code>/metrics</code> - Metrics for monitoring.

<details>

##### Description

This endpoint provides Prometheus-compatible metrics for monitoring the server.

The following metrics are available:

| Metric Name                            | Description                                                                |
| -------------------------------------- | -------------------------------------------------------------------------- |
| `http_requests_total`                  | Total number of HTTP requests received.                                    |
| `http_request_duration_seconds`        | Duration of HTTP requests in seconds.                                      |
| `http_concurrent_requests`             | Current number of concurrent HTTP requests being handled.                  |
| `http_connections_by_state`            | Current number of connections in each state (new, active, idle, hijacked). |
| `http_response_size_bytes`             | Size of HTTP responses in bytes.                                           |
| `http_request_size_bytes`              | Size of HTTP requests in bytes.                                            |
| `http_errors_total`                    | Total number of HTTP errors encountered.                                   |
| `server_uptime_seconds`                | Total uptime of the server in seconds.                                     |
| `grpc_server_handled_total`            | Total number of gRPC requests handled.                                     |
| `grpc_server_msg_received_total`       | Total number of gRPC messages received. See note below.                    |
| `grpc_server_msg_sent_total`           | Total number of gRPC messages sent.                                        |
| `grpc_server_started_total`            | Total number of gRPC requests started.                                     |
| `grpc_server_msg_received_bytes_total` | Total number of gRPC message bytes received. See note below.               |
| `grpc_server_msg_sent_bytes_total`     | Total number of gRPC message bytes sent. See note below.                   |

Additionally, the Prometheus client exposes default Go runtime metrics via the Go collector, including metrics like `go_goroutines` and `go_threads`. For more details, see the [go_collector.go](https://github.com/prometheus/client_golang/blob/main/prometheus/go_collector.go) in the Prometheus Go client.

Grpc metrics are provided by [go-grpc-middleware](https://github.com/grpc-ecosystem/go-grpc-middleware), except the byte counters.
`grpc_server_msg_received_total` also counts the final receive that returns end of stream or an error, so it is one higher than the number of messages for client and bidirectional streams.
The byte counters count wire bytes: the protobuf message (compressed, if gRPC compression is used) plus the 5-byte gRPC message header.
Only complete messages are counted, so bytes of a message that is cut off in the middle are not included.

##### Responses

| Status | Description                              |
| ------ | ---------------------------------------- |
| 200 OK | Metrics in prometheus exposition format. |

##### Example

```console
$ http GET http://localhost:8080/metrics
```

```text
# HELP http_requests_total Total number of HTTP requests received.
# TYPE http_requests_total counter
http_requests_total{method="GET",status_code="200"} 5
...
```

</details>

#### <code>/orca</code> - Load reports for client-side load balancing.

<details>

##### Description

Configures the ORCA load report used by Envoy's [client-side weighted round robin](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/load_balancing_policies/client_side_weighted_round_robin/v3/client_side_weighted_round_robin.proto) load balancer.
The report is sent in response headers or trailers of every HTTP and gRPC response, and streamed over gRPC (out-of-band reporting).
The configuration is per server instance.

`GET` returns the configuration, `PUT` replaces it and `DELETE` resets it.

##### Parameters

The `PUT` request body is a JSON object with the following fields:

| Name      | Description                                                                                                   | Default |
| --------- | ------------------------------------------------------------------------------------------------------------- | ------- |
| `report`  | Load report, see [`orca_load_report.proto`](proto/xds/data/orca/v3/orca_load_report.proto). Fields that are 0 are not sent. | `{}`    |
| `header`  | Report format in response headers: `none`, `text`, `json`, `bin` or `native`.                                  | `none`  |
| `trailer` | Report format in response trailers: `none`, `text`, `json`, `bin` or `native`.                                 | `none`  |
| `oob`     | Out-of-band reporting: `send`, `none` (send nothing) or `unimplemented` (reject the stream).                  | `send`  |

The formats `text`, `json` and `bin` use the `endpoint-load-metrics` header, and `native` uses `endpoint-load-metrics-bin`.

##### Responses

| Status          | Description                     |
| --------------- | ------------------------------- |
| 200 OK          | Configuration in JSON format.   |
| 204 No Content  | Configuration reset.            |
| 400 Bad Request | Invalid configuration.          |

##### Example

```console
$ http PUT http://localhost:8080/orca report:='{"cpu_utilization":0.8,"rps_fractional":100}' header=text
$ http http://localhost:8080/
```

```http
HTTP/1.1 200 OK
Endpoint-Load-Metrics: TEXT cpu_utilization=0.8, rps_fractional=100
...
```

</details>

#### <code>/grpc.EchoService/Echo</code> - A gRPC endpoint that returns request details.

<details>

##### Description

Endpoint that responds with details about incoming gRPC request.
For the service definition see [`proto/echo.proto`](proto/echo.proto).
The service supports gRPC reflection.

##### Example

To call the Echo method over HTTP/2:

```sh
$ grpcurl -cacert test/testdata/certs/ca.pem -cert test/testdata/certs/client.pem -key test/testdata/certs/client-key.pem -d '{"message": "Hello"}' localhost:8443 echo.EchoService/Echo
```

```json
{
  "message": "Hello",
  "headers": {
    ":authority": {
      "values": ["localhost:8443"]
    },
    "content-type": {
      "values": ["application/grpc"]
    },
    "grpc-accept-encoding": {
      "values": ["gzip"]
    },
    "user-agent": {
      "values": ["grpcurl/dev-build (no version set) grpc-go/1.61.0"]
    }
  },
  "remoteAddr": "127.0.0.1:47780",
  "tlsInfo": {
    "version": "TLS 1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "alpnNegotiatedProtocol": "h2",
    "peerCertificates": [
      {
        "subject": "CN=client",
        "issuer": "CN=ca",
        "serialNumber": "1755757675088411914",
        "notBefore": "2025-08-21T06:27:55Z",
        "notAfter": "2026-08-21T06:27:55Z"
      }
    ],
    "serverName": "localhost",
    "keyExchange": "X25519"
  }
}
```

Or using H2C (plaintext) transport:

```sh
$ grpcurl -plaintext -d '{"message": "Hello"}' localhost:8080 echo.EchoService/Echo
```

```json
{
  "message": "Hello",
  "headers": {
    ":authority": {
      "values": ["localhost:8080"]
    },
    "content-type": {
      "values": ["application/grpc"]
    },
    "grpc-accept-encoding": {
      "values": ["gzip"]
    },
    "user-agent": {
      "values": ["grpcurl/dev-build (no version set) grpc-go/1.61.0"]
    }
  },
  "remoteAddr": "127.0.0.1:60740"
}
```

</details>

#### <code>/grpc.EchoService/EchoCountdown</code> - A gRPC streaming endpoint that emits one message every second.

<details>

##### Description

Streams countdown messages starting from the specified value `start` down to zero, emitting one message per second.
For the service definition see [`proto/echo.proto`](proto/echo.proto).
The service supports gRPC reflection.

##### Example

```sh
$ grpcurl -cacert test/testdata/certs/ca.pem -cert test/testdata/certs/client.pem -key test/testdata/certs/client-key.pem -emit-defaults -d '{"start": 2}' localhost:8443 echo.EchoService/EchoCountdown
{
  "count": 2
}
{
  "count": 1
}
{
  "count": 0
}
```

</details>

#### <code>/grpc.EchoService/EchoDownload</code> - A gRPC server streaming endpoint that sends the requested number of bytes.

<details>

##### Description

Sends a stream of messages carrying a repeating pattern of bytes 0..255, continuing across messages.
The last message is shorter if `bytes` is not a multiple of `message_bytes`.
For the service definition see [`proto/echo.proto`](proto/echo.proto).
The service supports gRPC reflection.

##### Parameters

| Name            | Description                                     | Default   |
| --------------- | ----------------------------------------------- | --------- |
| `bytes`         | Total payload bytes to send.                    | 1048576   |
| `message_bytes` | Payload bytes per message.                      | 16384     |
| `throttle`      | Limit the sending rate to bytes/sec.            | unlimited |

Zero means the default. Negative values are rejected with `INVALID_ARGUMENT`.

##### Example

The payload is base64 encoded in grpcurl JSON output.

```sh
$ grpcurl -plaintext -d '{"bytes": 8, "message_bytes": 4}' localhost:8080 echo.EchoService/EchoDownload
{
  "payload": "AAECAw=="
}
{
  "payload": "BAUGBw=="
}
```

</details>

#### <code>/grpc.EchoService/EchoUpload</code> - A gRPC client streaming endpoint that counts received bytes.

<details>

##### Description

Accepts a stream of messages with payloads of any size.
After the client has sent all messages, responds once with the number of messages and total payload bytes received.
For the service definition see [`proto/echo.proto`](proto/echo.proto).
The service supports gRPC reflection.

##### Example

The payload is base64 encoded in grpcurl JSON input.

```sh
$ printf '{"payload":"aGVsbG8="}\n{"payload":"d29ybGQh"}\n' | grpcurl -plaintext -emit-defaults -d @ localhost:8080 echo.EchoService/EchoUpload
{
  "messages": "2",
  "totalBytes": "11"
}
```

</details>

#### <code>/grpc.EchoService/EchoStream</code> - A gRPC bidirectional streaming endpoint that acknowledges each message.

<details>

##### Description

Accepts a stream of messages with payloads of any size.
Responds to each received message with its sequence number, payload size and the total payload bytes received so far.
For the service definition see [`proto/echo.proto`](proto/echo.proto).
The service supports gRPC reflection.

##### Example

```sh
$ printf '{"payload":"aGVsbG8="}\n{"payload":"d29ybGQh"}\n' | grpcurl -plaintext -emit-defaults -d @ localhost:8080 echo.EchoService/EchoStream
{
  "sequence": "1",
  "messageBytes": "5",
  "totalBytes": "5"
}
{
  "sequence": "2",
  "messageBytes": "6",
  "totalBytes": "11"
}
```

</details>

#### <code>/apps/</code> - Returns a list of available applications.

#### <code>/apps/fetch.html</code> - Interactive HTTP request tool.

<details>

##### Description

A JavaScript application that enables users to make HTTP requests towards the
echoserver using different methods and view the responses.

![Image](https://github.com/user-attachments/assets/8dff4db9-fd9a-4b1c-86ac-e3be15d107cf)

</details>

#### <code>/apps/form.html</code> - HTML form submission.

<details>

##### Description

An HTML form that enables data submission using both `POST` and `GET` methods
towards the echoserver.

![Image](https://github.com/user-attachments/assets/0876d4fb-c9cf-4313-9a4a-d3ca40ecd378)

</details>

#### <code>/apps/oauth.html</code> - Interactive OAuth2 client.

<details>

##### Description

OAuth2-aware JavaScript application that implements the Authorization Code flow.
It allows users to interactively trigger login/refresh/logout and to make
authenticated requests towards the echoserver and view the responses.

![Image](https://github.com/user-attachments/assets/9d9f10d6-d110-4f11-b262-8018fbbdfc09)

</details>

#### <code>/apps/keycloak.html</code> - Interactive client using keycloak-js adapter.

<details>

##### Description

A JavaScript application that uses the [Keycloak-js](https://www.keycloak.org/securing-apps/javascript-adapter) JavaScript adapter to authenticate users.

![Image](https://github.com/user-attachments/assets/51f8c81c-dc27-46fb-9801-4966e3c88dce)

</details>

#### <code>/apps/streaming.html</code> - Streaming client.

<details>

##### Description

A JavaScript application that makes Server-Sent Events (SSE) or WebSocket connection towards the echoserver and displays the responses.

![Image](https://github.com/user-attachments/assets/e3555203-7994-46bd-879c-41a6094fc64f)

</details>

## Contributing

Please refer to [CONTRIBUTING.md](CONTRIBUTING.md).
