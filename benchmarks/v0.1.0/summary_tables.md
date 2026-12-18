## MCPAudit Benchmark (seed=42, total_cases=120)

| Baseline | Escaped Defects (Classes 1-7) | False Positives (Class 8) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `naive_smoke` | 105/105 (100.0%) | 0/15 (0.0%) | 34.815 | 70.121 | 70.2 |
| `schema_only` | 90/105 (85.71%) | 0/15 (0.0%) | 34.993 | 45.233 | 68.3 |
| `mcp_audit` | 0/105 (0.0%) | 0/15 (0.0%) | 51.16 | 64.782 | 68.5 |

### Escaped Defects by Class

| Defect Class | Naive Smoke | Schema-Only | MCPAudit |
|---|---:|---:|---:|
| `1_notification_reply_violation` | 15/15 | 15/15 | 0/15 |
| `2_parse_and_method_error_failure` | 15/15 | 15/15 | 0/15 |
| `3_tool_poisoning_instruction` | 15/15 | 15/15 | 0/15 |
| `4_tool_poisoning_invisible_unicode` | 15/15 | 15/15 | 0/15 |
| `5_invalid_or_duplicate_tool_schema` | 15/15 | 0/15 | 0/15 |
| `6_path_traversal_leak` | 15/15 | 15/15 | 0/15 |
| `7_ssrf_userinfo_accepted` | 15/15 | 15/15 | 0/15 |
