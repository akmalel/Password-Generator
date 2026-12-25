# Password Generator

[![Tests](https://github.com/akmalel/Password-Generator/actions/workflows/tests.yml/badge.svg)](https://github.com/akmalel/Password-Generator/actions/workflows/tests.yml)

A command-line password and passphrase generator in Python. It has no dependencies beyond the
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
| `-w`, `--words N` | Generate a passphrase of N random words instead (minimum 4) |
| `-l`, `--length N` | Characters per password (default 20, minimum 8) |
| `-n`, `--count N` | How many to generate |
| `--no-lower`, `--no-upper`, `--no-digits`, `--no-symbols` | Leave out a character type |
| `--symbols=CHARS` | Use only these symbols, for sites that reject some |
| `--exclude-ambiguous` | Leave out look-alikes such as `l`, `1`, `O` and `0` |
| `-s`, `--strength` | Also print the strength in bits |

For example, five 16-character passwords that use only `-`, `_` and `!` as symbols:

```
py Password_Generator.py -l 16 -n 5 --symbols=-_!
```

## Passphrases

A passphrase is easier to type and remember, which suits a password manager's
master password or a device login:

```
py Password_Generator.py --words 6
```

Six words give about 78 bits of strength. Let the generator choose the words:
picking your own, or rerunning until you like one, makes it weaker. `--words`
works with `--count` and `--strength` only.

## Keeping them safe

Passwords are printed to the screen and never saved. Store them in a password
manager.

## Run the tests

```
cd "Password Generator"
py -m unittest
```

## Credits

`eff_large_wordlist.txt` is the [EFF large wordlist](https://www.eff.org/dice)
by the Electronic Frontier Foundation, with the dice numbers removed. It is
licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
