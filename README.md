# Password Generator

A command-line password generator in Python. It has no dependencies beyond the
standard library.

Passwords come from Python's `secrets` module, which uses the operating system's
secure random source. By default each one is 20 characters long and contains at
least one lowercase letter, uppercase letter, digit and symbol.

## Run it

You need Python 3.12 or newer.

```
cd "Password Generator"
py Password_Generator.py
```

On macOS or Linux, use `python3` instead of `py`. You can also open
`Password Generator.sln` in Visual Studio.

## Options

| Option | What it does |
| --- | --- |
| `-l`, `--length N` | Characters per password (default 20, minimum 8) |
| `-n`, `--count N` | How many passwords to generate |
| `--no-lower`, `--no-upper`, `--no-digits`, `--no-symbols` | Leave out a character type |
| `--symbols=CHARS` | Use only these symbols, for sites that reject some |
| `--exclude-ambiguous` | Leave out look-alikes such as `l`, `1`, `O` and `0` |
| `-s`, `--strength` | Also print the strength in bits |

For example, five 16-character passwords that use only `-`, `_` and `!` as symbols:

```
py Password_Generator.py -l 16 -n 5 --symbols=-_!
```

Passwords are printed to the screen and never saved. Store them in a password
manager.

## Run the tests

```
cd "Password Generator"
py -m unittest
```
