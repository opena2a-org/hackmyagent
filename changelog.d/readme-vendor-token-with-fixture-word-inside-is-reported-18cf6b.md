---
type: fixed
---
#### A vendor token in a README or CHANGELOG is reported when its random body holds TEST, XXX or another fixture word inside it

- In README, CHANGELOG, LICENSE, CONTRIBUTING, HISTORY and AUTHORS documents, a vendor-prefixed token such as a GitLab personal access token now keeps its `AST-CRED-*` findings when a fixture word (FAKE, EXAMPLE, PLACEHOLDER, TEST, DUMMY, SAMPLE, XXX) appears inside the random run of its body, in any case, as `Test` or `xxx`.
- A body reads as a placeholder when a fixture word is the whole body, begins or ends it, or stands between delimiters such as `_TEST_` or `-xxxx-`, or when `YOUR_` begins the body or follows a delimiter. A body of one repeated character or an alphabet run reads as a placeholder as before.
