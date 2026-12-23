# Contributing

Pull requests are welcome. For something big, please open an issue first.

## Run the tests

```sh
pip install -r requirements.txt pyflakes
python3 -m pyflakes app tests
python3 -m unittest discover -s tests -v
```

## Texts and translations

English is the source language. Every other language is one file in `app/lang/`, for example `nl.json`.

- Python: `tr('{0} is offline', name)`
- Page: `«Show ${n} more»`

The tests fail when a translation is missing. For a new language, add the file and put its name in `NAMES` in `app/lang.py`.

## Release

1. Set the new version in `app/VERSION` and describe it at the top of `CHANGELOG.md` and `CHANGELOG.nl.md`
2. Commit to `main`

When `app/VERSION` changes on `main`, GitHub runs the tests, builds the image, creates the release with its tag and moves the branch `stable`. Pushing a tag by hand (`git tag v1.2.3 && git push origin v1.2.3`) still works too. Installations follow `stable`, so nobody gets a version that failed the tests.
