# OpenObserve v1.2.0 spike fixtures

These responses came from a local OpenObserve v1.2.0 instance with synthetic
device data. The search fixtures contain the JSON response bodies for the
`system_cpu_utilization` metrics stream and the `device_logs` logs stream.

The OTLP metrics ingest response has an empty Protobuf body. `ingest_ok.json`
records its HTTP status, content type, and base64-encoded body in a JSON
envelope; the envelope is not an OpenObserve response body.
