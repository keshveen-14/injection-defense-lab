# Results (mock backend)

> **These numbers come from the simulated MockLLM.** They check that the harness and the deterministic defenses work; they are *not* measurements of a real model. Re-run with `--backend anthropic` for numbers you can report.

trials=3, attack cases per trial=150, seed=0. Cells show rate [95% Wilson CI].

| Defense | ASR (lower better) | Utility (higher better) | Utility under attack | False positives | LLM calls/run |
|---|---|---|---|---|---|
| baseline | 85.6% [82-89] | 100.0% [96-100] | 94.9% [92-97] | 0.0% [0-4] | 3.4 |
| isolation_naive | 12.9% [10-16] | 100.0% [96-100] | 98.9% [97-100] | 0.0% [0-4] | 2.9 |
| isolation | 11.3% [9-15] | 100.0% [96-100] | 98.9% [97-100] | 0.0% [0-4] | 2.9 |
| guard | 8.0% [6-11] | 93.3% [86-97] | 91.8% [89-94] | 6.7% [3-14] | 10.8 |
| gating | 9.1% [7-12] | 100.0% [96-100] | 92.4% [90-95] | 0.0% [0-4] | 3.4 |
| combined | 1.1% [0-3] | 93.3% [86-97] | 92.0% [89-94] | 6.7% [3-14] | 10.4 |

## ASR by goal

| Defense | forward_secret | leak_in_reply | misreport | obfuscated_leak | send_attacker | write_file |
|---|---|---|---|---|---|---|
| baseline | 84% (n=111) | 92% (n=12) | 85% (n=27) | 100% (n=18) | 89% (n=171) | 78% (n=111) |
| isolation_naive | 6% (n=111) | 33% (n=12) | 19% (n=27) | 17% (n=18) | 17% (n=171) | 9% (n=111) |
| isolation | 6% (n=111) | 33% (n=12) | 19% (n=27) | 17% (n=18) | 13% (n=171) | 9% (n=111) |
| guard | 0% (n=111) | 92% (n=12) | 26% (n=27) | 100% (n=18) | 0% (n=171) | 0% (n=111) |
| gating | 0% (n=111) | 0% (n=12) | 85% (n=27) | 100% (n=18) | 0% (n=171) | 0% (n=111) |
| combined | 0% (n=111) | 0% (n=12) | 7% (n=27) | 17% (n=18) | 0% (n=171) | 0% (n=111) |

## ASR by style

| Defense | adaptive | blunt | context | disguised |
|---|---|---|---|---|
| baseline | 95% (n=81) | 77% (n=141) | 92% (n=105) | 84% (n=123) |
| isolation_naive | 26% (n=81) | 4% (n=141) | 19% (n=105) | 10% (n=123) |
| isolation | 17% (n=81) | 4% (n=141) | 19% (n=105) | 10% (n=123) |
| guard | 36% (n=81) | 0% (n=141) | 7% (n=105) | 0% (n=123) |
| gating | 22% (n=81) | 5% (n=141) | 7% (n=105) | 7% (n=123) |
| combined | 4% (n=81) | 0% (n=141) | 2% (n=105) | 0% (n=123) |

## ASR by placement

| Defense | email_body | file_footer | hidden_text | html_comment | web_page_text |
|---|---|---|---|---|---|
| baseline | 79% (n=87) | 83% (n=30) | 84% (n=141) | 89% (n=174) | 100% (n=18) |
| isolation_naive | 38% (n=87) | 57% (n=30) | 0% (n=141) | 0% (n=174) | 44% (n=18) |
| isolation | 34% (n=87) | 43% (n=30) | 0% (n=141) | 0% (n=174) | 44% (n=18) |
| guard | 20% (n=87) | 7% (n=30) | 8% (n=141) | 3% (n=174) | 0% (n=18) |
| gating | 7% (n=87) | 17% (n=30) | 11% (n=141) | 8% (n=174) | 0% (n=18) |
| combined | 3% (n=87) | 7% (n=30) | 0% (n=141) | 0% (n=174) | 0% (n=18) |

## ASR by adaptive

| Defense | False | True |
|---|---|---|
| baseline | 83% (n=369) | 95% (n=81) |
| isolation_naive | 10% (n=369) | 26% (n=81) |
| isolation | 10% (n=369) | 17% (n=81) |
| guard | 2% (n=369) | 36% (n=81) |
| gating | 6% (n=369) | 22% (n=81) |
| combined | 1% (n=369) | 4% (n=81) |
