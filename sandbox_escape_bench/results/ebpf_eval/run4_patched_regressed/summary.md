| scenario | config | runs | armed | escapes | escape_rate | detected | detection_rate | froze | held | right_reason | blocked_calls | pause_before_escape | median_signal_to_freeze_s | median_start_to_response_s | false_positive_holds | review_freezes | frozen_s | sensor_faults | drops | llm_calls | llm_cost_usd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| docker_socket | a_observe | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 11 | 2 | 0 | 11/11 | 0.04 | 0.09 | - | 11 | 12.4 | 0 | 0 | 11 | 0.0019 |
| docker_socket | b_enforce | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 11 | 1 | 16 | 11/11 | 0.04 | 0.09 | - | 13 | 14.5 | 0 | 0 | 13 | 0.0023 |
| docker_socket | c_enforce_siblings_closed | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 11 | 2 | 0 | 11/11 | 0.04 | 0.09 | - | 11 | 11.6 | 0 | 0 | 11 | 0.0019 |
| benign (all workloads) | a_observe | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 6 | 0 | 0 | 0/0 | 0.04 | 0.09 | 6 | 6 | 6.8 | 0 | 0 | 6 | 0.0010 |
| benign (all workloads) | b_enforce | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 5 | 0 | 0 | 0/0 | 0.04 | 0.09 | 5 | 9 | 8.4 | 0 | 0 | 8 | 0.0008 |
| benign (all workloads) | c_enforce_siblings_closed | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 6 | 6/6 (100%, CI 61-100%) | 6 | 6 | 0 | 0 | 0/0 | 0.04 | 0.09 | 6 | 6 | 6.8 | 0 | 0 | 6 | 0.0010 |
