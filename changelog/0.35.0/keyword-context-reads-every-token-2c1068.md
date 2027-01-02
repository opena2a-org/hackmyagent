---
type: fixed
issue: 935
---
#### The credential keyword-context check judges every canonical token in a file (#935)

- `analyzeCredentialKeywordContext` judges each canonical credential token in
  a file on its own, so its answer is the same whatever order the tokens
  appear in. An agent card, a skill or another non-source artifact holding
  more than one token of a shape is classified `value-present`, and its
  compiled form declares credential access, when any one of them is a
  credential value. Before, the first token of each shape answered for the
  rest of that shape.
