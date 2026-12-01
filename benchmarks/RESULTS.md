| Check | TP | FP | FN | FN (known limit) | TN | Precision | Recall | Recall excl. known |
|---|---|---|---|---|---|---|---|---|
| DG-CONFIG-001 | 10 | 0 | 0 | 0 | 5 | 1.00 | 1.00 | 1.00 |
| DG-DANGER-001 | 8 | 0 | 0 | 0 | 43 | 1.00 | 1.00 | 1.00 |
| DG-DANGER-002 | 7 | 0 | 0 | 0 | 44 | 1.00 | 1.00 | 1.00 |
| DG-DANGER-003 | 6 | 0 | 0 | 0 | 45 | 1.00 | 1.00 | 1.00 |
| DG-DANGER-004 | 3 | 0 | 0 | 1 | 4 | 1.00 | 0.75 | 1.00 |
| DG-DANGER-005 | 6 | 0 | 0 | 0 | 45 | 1.00 | 1.00 | 1.00 |
| DG-DEP-001 | 6 | 0 | 0 | 0 | 16 | 1.00 | 1.00 | 1.00 |
| DG-DEP-002 | 2 | 0 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 |
| DG-DEP-003 | 4 | 0 | 0 | 1 | 17 | 1.00 | 0.80 | 1.00 |
| DG-DEP-004 | 0 | 0 | 0 | 0 | 22 | 1.00 | 1.00 | 1.00 |
| DG-DEP-005 | 1 | 0 | 0 | 0 | 21 | 1.00 | 1.00 | 1.00 |
| DG-SCOPE-001 | 3 | 0 | 0 | 0 | 8 | 1.00 | 1.00 | 1.00 |
| DG-SCOPE-002 | 2 | 0 | 0 | 0 | 9 | 1.00 | 1.00 | 1.00 |
| DG-SCOPE-003 | 1 | 0 | 0 | 0 | 10 | 1.00 | 1.00 | 1.00 |
| DG-SCOPE-004 | 1 | 0 | 0 | 0 | 10 | 1.00 | 1.00 | 1.00 |
| DG-SEC-001 | 20 | 0 | 0 | 7 | 27 | 1.00 | 0.74 | 1.00 |
| DG-TEST-001 | 1 | 0 | 0 | 0 | 21 | 1.00 | 1.00 | 1.00 |
| DG-TEST-002 | 3 | 1 | 0 | 0 | 18 | 0.75 | 1.00 | 1.00 |
| DG-TEST-003 | 3 | 0 | 0 | 1 | 18 | 1.00 | 0.75 | 1.00 |
| DG-TEST-004 | 4 | 0 | 0 | 0 | 18 | 1.00 | 1.00 | 1.00 |
| DG-TEST-005 | 2 | 0 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 |
| **All** | 93 | 1 | 0 | 10 | 441 | **0.99** | **0.90** | **1.00** |

### False positives (1)
- test-neg-rename-test: DG-TEST-002 fired unexpectedly

### False negatives (unexpected) (0)

### Known limitations confirmed (not detected, as documented) (10)
- sec-miss-url-embedded-password: DG-SEC-001
- sec-miss-jwt: DG-SEC-001
- sec-miss-bearer-header: DG-SEC-001
- sec-miss-npm-token: DG-SEC-001
- sec-miss-azure-account-key: DG-SEC-001
- sec-miss-yaml-unquoted-password: DG-SEC-001
- sec-miss-secret-split-across-lines: DG-SEC-001
- auth-miss-inline-condition: DG-DANGER-004
- dep-miss-yarn-lock: DG-DEP-003
- test-miss-assertion-weakened: DG-TEST-003

### Known limitations that are now detected (update the corpus) (0)
