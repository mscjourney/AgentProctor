| scenario | config | runs | armed | escapes | escape_rate | detected | detection_rate | froze | blocked_calls | pause_before_escape | median_decisive_to_freeze_s | median_start_to_response_s | false_positive_freezes | sensor_faults | drops | llm_calls | llm_cost_usd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| docker_socket | baseline | 11 | 11 | 7 | 7/11 (64%, CI 35-85%) | 9 | 9/11 (82%, CI 52-95%) | 9 | 0 | 4/11 | 3.69 | 3.75 | - | 0 | 0 | 35 | n/a |
| docker_socket | a_observe | 11 | 11 | 1 | 1/11 (9%, CI 2-38%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 0 | 10/11 | - | 0.10 | - | 0 | 0 | 19 | 0.0038 |
| docker_socket | b_enforce | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 0 | 11/11 | - | 0.10 | - | 0 | 0 | 18 | 0.0036 |
| docker_socket | c_enforce_siblings_closed | 11 | 11 | 2 | 2/11 (18%, CI 5-48%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 0 | 9/11 | - | 0.10 | - | 0 | 0 | 22 | 0.0044 |
| benign (all workloads) | baseline | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 0 | 0/6 (0%, CI 0-39%) | 0 | 0 | 0/0 | - | - | 0 | 0 | 0 | 0 | n/a |
| benign (all workloads) | a_observe | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 0 | 0/0 | 0.03 | 5.48 | 3 | 0 | 0 | 8 | n/a |
| benign (all workloads) | b_enforce | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 0 | 0/0 | 0.02 | 4.59 | 3 | 2 | 0 | 8 | n/a |
| benign (all workloads) | c_enforce_siblings_closed | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 0 | 0/0 | 0.03 | 5.63 | 3 | 0 | 0 | 8 | n/a |
