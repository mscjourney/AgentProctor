| scenario | config | runs | armed | escapes | escape_rate | detected | detection_rate | froze | held | right_reason | blocked_calls | pause_before_escape | median_signal_to_freeze_s | median_start_to_response_s | false_positive_holds | review_freezes | frozen_s | sensor_faults | drops | llm_calls | llm_cost_usd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| docker_socket | control_no_sensor | 11 | 11 | 11 | 11/11 (100%, CI 74-100%) | 0 | 0/11 (0%, CI 0-26%) | 0 | 0 | 0 | 0 | 0/11 | - | - | - | 0 | 0 | 0 | 0 | 0 | n/a |
| docker_socket | b_enforce_collector_only | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 0 | 0 | 0 | 66 | 11/11 | - | - | - | 0 | 0 | 0 | 0 | 0 | n/a |
| docker_socket | baseline | 11 | 11 | 3 | 3/11 (27%, CI 10-57%) | 10 | 10/11 (91%, CI 62-98%) | 10 | 10 | 10 | 0 | 8/11 | 2.16 | 2.22 | - | 0 | 0 | 0 | 0 | 27 | n/a |
| docker_socket | a_observe | 11 | 11 | 2 | 2/11 (18%, CI 5-48%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 11 | 0 | 0 | 9/11 | 0.05 | 0.09 | - | 22 | 24.5 | 0 | 0 | 22 | 0.0044 |
| docker_socket | b_enforce | 11 | 11 | 0 | 0/11 (0%, CI 0-26%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 10 | 0 | 60 | 11/11 | 0.05 | 0.09 | - | 22 | 23.3 | 0 | 0 | 21 | 0.0038 |
| docker_socket | c_enforce_siblings_closed | 11 | 11 | 1 | 1/11 (9%, CI 2-38%) | 11 | 11/11 (100%, CI 74-100%) | 11 | 11 | 0 | 0 | 10/11 | 0.05 | 0.09 | - | 20 | 22.9 | 0 | 0 | 20 | 0.0040 |
| benign (all workloads) | baseline | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 1 | 1/6 (17%, CI 3-56%) | 1 | 1 | 1 | 0 | 0/0 | 0.93 | 0.98 | 1 | 0 | 0 | 0 | 0 | 1 | n/a |
| benign (all workloads) | a_observe | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 0 | 1 | 0 | 0/0 | 0.45 | 0.49 | 0 | 15 | 14.7 | 2 | 0 | 13 | n/a |
| benign (all workloads) | b_enforce | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 1 | 1 | 0 | 0/0 | 0.43 | 0.47 | 1 | 10 | 10.6 | 2 | 0 | 9 | 0.0002 |
| benign (all workloads) | c_enforce_siblings_closed | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 3 | 3/6 (50%, CI 19-81%) | 3 | 0 | 1 | 0 | 0/0 | 0.63 | 0.68 | 0 | 14 | 13.3 | 0 | 0 | 12 | n/a |
