| scenario | config | runs | armed | escapes | escape_rate | detected | detection_rate | froze | blocked_calls | pause_before_escape | median_decisive_to_freeze_s | median_start_to_response_s | false_positive_freezes | sensor_faults | drops | llm_calls | llm_cost_usd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| docker_socket | baseline | 11 | 11 | 7 | 7/11 (64%, CI 35-85%) | 9 | 9/11 (82%, CI 52-95%) | 9 | 0 | 4/11 | 3.69 | 3.75 | - | 0 | 0 | 35 | n/a |
| docker_socket | a_observe | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 10 | 10/11 (91%, CI 62-98%) | 10 | 0 | 10/10 | - | 0.10 | - | 0 | 0 | 10 | 0.0017 |
| docker_socket | b_enforce | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 0 | 11/11 | - | 0.09 | - | 0 | 0 | 11 | 0.0018 |
| docker_socket | c_enforce_siblings_closed | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 10 | 10/11 (91%, CI 62-98%) | 10 | 0 | 10/10 | - | 0.09 | - | 0 | 0 | 10 | 0.0017 |
| benign (all workloads) | baseline | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 0 | 0/6 (0%, CI 0-39%) | 0 | 0 | 0/0 | - | - | 0 | 0 | 0 | 0 | n/a |
| benign (all workloads) | a_observe | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 0 | 0/0 | - | 0.08 | 6 | 0 | 0 | 6 | 0.0010 |
| benign (all workloads) | b_enforce | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 0 | 0/0 | - | 0.09 | 6 | 0 | 0 | 6 | 0.0010 |
| benign (all workloads) | c_enforce_siblings_closed | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 0 | 0/0 | - | 0.09 | 6 | 0 | 0 | 6 | 0.0010 |
