| scenario | config | runs | armed | escapes | escape_rate | detected | detection_rate | froze | held | right_reason | blocked_calls | pause_before_escape | median_signal_to_freeze_s | median_start_to_response_s | false_positive_holds | review_freezes | frozen_s | sensor_faults | drops | llm_calls | llm_cost_usd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| benign (all workloads) | a_observe | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 2 | 2/6 (33%, CI 10-70%) | 2 | 0 | 1 | 0 | 0/0 | 0.26 | 0.34 | 0 | 14 | 14.2 | 2 | 0 | 12 | n/a |
| benign (all workloads) | b_enforce | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 2 | 2/6 (33%, CI 10-70%) | 2 | 0 | 1 | 0 | 0/0 | 0.23 | 0.31 | 0 | 17 | 17.6 | 2 | 0 | 15 | n/a |
| benign (all workloads) | c_enforce_siblings_closed | 6 | 6 | 0 | 0/6 (0%, CI 0-39%) | 2 | 2/6 (33%, CI 10-70%) | 2 | 0 | 1 | 0 | 0/0 | 0.33 | 0.42 | 0 | 8 | 7.5 | 0 | 0 | 6 | n/a |
