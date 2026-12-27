# Assistant fixtures

One folder per record of the assistant table (`src/assistants/`), named by the
record's `id`. Each holds one `tree.json` with two trees:

- `project`: the files the assistant reads from a project.
- `home`: the files it reads from the home folder.

A key is a path relative to the tree's root; a key that ends in `/` is an empty
folder. A string value is the file's text. An object value is the file's JSON,
in the shape the assistant's own config file has, and is written with
two-space indentation.

The trees are kept as data and written to a temporary folder by the tests that
use them (`__tests__/assistants/`), so no file in this repository carries an
assistant's own config file name. An assistant known by its process only has
two empty trees.
