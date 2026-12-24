- tollbooth-dpyc 0.140.0 → 0.141.0, with the `telemetry` extra enabled.
  `service_status` now publishes `telemetry_version` 1 and a compact
  OpenTelemetry snapshot (process CPU, RSS, and start time; tool, HTTP,
  Neon, LLM, and job counters). Collection is request-driven; an OTLP
  push runs only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
