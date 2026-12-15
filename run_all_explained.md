# `run_all.py` Explained Line by Line

## 1. What does this file do?

`run_all.py` is an orchestrator for a VAPT (Vulnerability Assessment and
Penetration Testing) pipeline.

Instead of manually running five Python scripts one after another, this
file runs them in the correct order:

``` text
scan -> enrich -> match -> chains -> report
```

Each stage runs a separate Python file and is expected to produce an
output file. The next stage can use that output.

The five stages are:

  Stage    Python script           Expected output
  -------- ----------------------- -------------------------------
  scan     `scanner.py`            `scan_findings.json`
  enrich   `enricher.py`           `scan_findings_enriched.json`
  match    `incident_matcher.py`   `master_report.json`
  chains   `attack_paths.py`       `final_report.json`
  report   `report_generator.py`   `report.html`

**Important:** `run_all.py` coordinates the scripts. It does not itself
perform the scanning, enrichment, matching, attack-path analysis, or
HTML report generation.

------------------------------------------------------------------------

## 2. The complete original code

``` python
import os, sys, shutil, subprocess, argparse

STAGES = [
    ("scan",   "scanner.py",          "scan_findings.json"),
    ("enrich", "enricher.py",         "scan_findings_enriched.json"),
    ("match",  "incident_matcher.py", "master_report.json"),
    ("chains", "attack_paths.py",     "final_report.json"),
    ("report", "report_generator.py", "report.html"),
]
NAMES = [s[0] for s in STAGES]

def preflight(start):
    ok = True
    def need(cond, msg):
        nonlocal ok
        if not cond:
            print(f"  [X] {msg}"); ok = False
        else:
            print(f"  [OK] {msg.split(' ')[0]} found/installed")
    for _, script, _ in STAGES[NAMES.index(start):]:
        need(os.path.exists(script), f"{script} missing")
    if start in ("scan", "enrich"):
        need(os.path.exists("config.py"), "config.py missing - needs NVD_API_KEY")
    if start == "scan":
        need(shutil.which("nmap") is not None, "nmap not installed - sudo apt install nmap")
        try: import nmap  # noqa
        except ImportError: need(False, "python-nmap missing - pip install python-nmap")
    if start in ("scan", "enrich"):
        try: import requests  # noqa
        except ImportError: need(False, "requests missing - pip install requests")
    if NAMES.index(start) <= NAMES.index("match"):
        need(os.path.exists("incident_dataset.json"), "incident_dataset.json missing - matcher needs it")
    if start != "scan":
        prev_out = STAGES[NAMES.index(start) - 1][2]
        need(os.path.exists(prev_out), f"{prev_out} missing - run an earlier stage first")
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default=None)
    ap.add_argument("--start-at", choices=NAMES, default="scan")
    a = ap.parse_args()

    print("Preflight checks:")
    if not preflight(a.start_at):
        print("\\nFix the [X] items above and re-run."); sys.exit(1)

    for name, script, out in STAGES[NAMES.index(a.start_at):]:
        print(f"\\n{'#'*60}\\n# STAGE: {name}  ({script})\\n{'#'*60}")
        if os.path.exists(out): os.remove(out)      # never trust stale output
        cmd = [sys.executable, script]
        if name == "scan" and a.target: cmd.append(a.target)
        rc = subprocess.call(cmd)
        if rc != 0 or not os.path.exists(out):
            print(f"\\n[FAILED] Stage '{name}' did not produce {out}. Stopping.")
            sys.exit(1)
        print(f"[PASSED] {name} -> {out}")

    print("\\nALL STAGES PASSED. Open report.html in your browser.")

if __name__ == "__main__":
    main()
```

------------------------------------------------------------------------

# Part A: Imports

## 3. Importing modules

``` python
import os, sys, shutil, subprocess, argparse
```

`import` makes functionality from Python modules available to your
program.

This line imports five modules.

### `os`

Provides functions for interacting with the operating system and
filesystem.

Functions used in this file:

-   `os.path.exists(path)` checks whether a file or directory exists.
-   `os.remove(path)` deletes a file.

Example:

``` python
import os

print(os.path.exists("scanner.py"))
```

If `scanner.py` exists in the current working directory, the result is
`True`. Otherwise, it is `False`.

### `sys`

Provides access to Python interpreter and runtime information.

Functions and attributes used here:

-   `sys.executable` gives the path of the Python interpreter currently
    running this program.
-   `sys.exit(1)` terminates the program with a non-zero exit status.

Example:

``` python
import sys

print(sys.executable)
```

Possible output:

``` text
/usr/bin/python3
```

### `shutil`

Provides high-level file and system utilities.

Function used here:

``` python
shutil.which("nmap")
```

It searches the system's `PATH` for an executable named `nmap`.

If found, it returns its path. If not found, it returns `None`.

### `subprocess`

Allows Python to start and communicate with other programs.

Function used here:

``` python
subprocess.call(cmd)
```

It executes the command represented by `cmd` as a separate process and
returns its exit code.

This is how `run_all.py` launches `scanner.py`, `enricher.py`, and the
other scripts.

### `argparse`

Used to read and interpret command-line arguments.

For example:

``` bash
python3 run_all.py 192.168.56.101 --start-at match
```

`argparse` extracts the target IP and requested starting stage.

------------------------------------------------------------------------

# Part B: Pipeline configuration

## 4. The `STAGES` list

``` python
STAGES = [
    ("scan",   "scanner.py",          "scan_findings.json"),
    ("enrich", "enricher.py",         "scan_findings_enriched.json"),
    ("match",  "incident_matcher.py", "master_report.json"),
    ("chains", "attack_paths.py",     "final_report.json"),
    ("report", "report_generator.py", "report.html"),
]
```

This creates a list named `STAGES`.

Each item inside the list is a tuple containing three values:

``` python
(stage_name, python_script, expected_output)
```

For example:

``` python
("scan", "scanner.py", "scan_findings.json")
```

means:

-   Stage name: `scan`
-   Script to execute: `scanner.py`
-   Output expected after execution: `scan_findings.json`

### What is a tuple?

A tuple is an ordered collection of values.

Example:

``` python
person = ("Abhishek", 21, "CSE")

print(person[0])  # Abhishek
print(person[1])  # 21
print(person[2])  # CSE
```

Tuple indexing starts at zero.

In your program, each stage is represented by a tuple.

### Why store the stages like this?

Instead of writing separate execution code for five scripts, the program
stores their details in one list.

A loop can then process every stage using the same logic.

------------------------------------------------------------------------

## 5. Creating the `NAMES` list

``` python
NAMES = [s[0] for s in STAGES]
```

This is called a **list comprehension**.

Let's understand it.

### Step 1: `for s in STAGES`

It loops through every tuple in `STAGES`.

On the first iteration:

``` python
s = ("scan", "scanner.py", "scan_findings.json")
```

On the second iteration:

``` python
s = ("enrich", "enricher.py", "scan_findings_enriched.json")
```

And so on.

### Step 2: `s[0]`

This selects the first element of each tuple.

For example:

``` python
s = ("scan", "scanner.py", "scan_findings.json")

s[0]  # scan
s[1]  # scanner.py
s[2]  # scan_findings.json
```

### Step 3: Build a new list

The comprehension collects the first element of every tuple.

The result is:

``` python
NAMES = ["scan", "enrich", "match", "chains", "report"]
```

This list is useful when checking which stage the user wants to start
from.

Equivalent longer code:

``` python
NAMES = []

for s in STAGES:
    NAMES.append(s[0])
```

Both versions produce the same list.

------------------------------------------------------------------------

# Part C: The `preflight()` function

## 6. Function definition

``` python
def preflight(start):
```

`def` is used to define a function.

The function is named `preflight` and accepts one parameter called
`start`.

A parameter is a variable that receives a value when the function is
called.

Later, the program calls it like this:

``` python
preflight(a.start_at)
```

If the user runs:

``` bash
python3 run_all.py --start-at match
```

then:

``` python
start = "match"
```

### What does preflight mean?

A preflight check happens before the main work starts.

This function checks whether the files, executables, and Python packages
needed by the selected stages are available.

It tries to catch missing requirements before the pipeline starts.

------------------------------------------------------------------------

## 7. Initial status variable

``` python
ok = True
```

Creates a Boolean variable named `ok`.

A Boolean has one of two values:

``` python
True
False
```

Initially, the program assumes all checks will pass.

If a required item is missing, `ok` will become `False`.

------------------------------------------------------------------------

## 8. Nested function: `need()`

``` python
def need(cond, msg):
```

This defines another function inside `preflight()`.

A function defined inside another function is called a nested function.

It accepts two parameters:

-   `cond`: A condition that should be true.
-   `msg`: A message describing the requirement.

Example call:

``` python
need(os.path.exists("scanner.py"), "scanner.py missing")
```

Here:

-   `cond` receives the result of `os.path.exists("scanner.py")`.
-   `msg` receives `"scanner.py missing"`.

The function checks whether the requirement is satisfied.

------------------------------------------------------------------------

## 9. The `nonlocal` keyword

``` python
nonlocal ok
```

This is an important Python concept.

`ok` was created inside `preflight()`, but the nested function `need()`
also needs to modify it.

`nonlocal` tells Python:

"Use the `ok` variable from the nearest enclosing function scope instead
of creating a new local variable."

Without `nonlocal`, assigning to `ok` inside `need()` would create a
separate local variable.

Example:

``` python
def outer():
    count = 0

    def inner():
        nonlocal count
        count = 10

    inner()
    print(count)

outer()
```

Output:

``` text
10
```

In your program, `need()` uses `nonlocal ok` so that a failed check can
update the main `preflight()` status.

------------------------------------------------------------------------

## 10. Check whether a requirement passed

``` python
if not cond:
```

`if` executes its indented block when the condition is true.

`not` reverses a Boolean value:

  `cond`    `not cond`
  --------- ------------
  `True`    `False`
  `False`   `True`

So this means:

"If the requirement did not pass, execute the following code."

### Print the failure message

``` python
print(f"  [X] {msg}"); ok = False
```

This line contains two statements separated by a semicolon.

First:

``` python
print(f"  [X] {msg}")
```

The `f` before the string makes it an f-string.

An f-string allows Python variables to be inserted inside `{}`.

Example:

``` python
msg = "scanner.py missing"

print(f"[X] {msg}")
```

Output:

``` text
[X] scanner.py missing
```

Second:

``` python
ok = False
```

Marks the overall preflight result as failed.

### If the requirement passed

``` python
else:
    print(f"  [OK] {msg.split(' ')[0]} found/installed")
```

`else` executes when `cond` is true.

Let's understand:

``` python
msg.split(' ')
```

The `split()` method separates a string wherever it finds a space.

Example:

``` python
msg = "scanner.py missing"

print(msg.split(' '))
```

Output:

``` python
["scanner.py", "missing"]
```

Then:

``` python
msg.split(' ')[0]
```

selects the first item:

``` text
scanner.py
```

So the program prints:

``` text
[OK] scanner.py found/installed
```

This is just a shorter way to display the name of the requirement.

------------------------------------------------------------------------

## 11. Check the required scripts

``` python
for _, script, _ in STAGES[NAMES.index(start):]:
```

This is a `for` loop with tuple unpacking and list slicing.

Let's break it down.

### `NAMES.index(start)`

The `.index()` method returns the position of an element in a list.

Example:

``` python
NAMES = ["scan", "enrich", "match", "chains", "report"]

NAMES.index("scan")    # 0
NAMES.index("enrich")  # 1
NAMES.index("match")   # 2
NAMES.index("chains")  # 3
NAMES.index("report")  # 4
```

Suppose:

``` python
start = "match"
```

Then:

``` python
NAMES.index(start)
```

returns:

``` python
2
```

### `STAGES[2:]`

List slicing selects a portion of a list.

General syntax:

``` python
my_list[start:end]
```

If the ending index is omitted, Python selects everything until the end.

Therefore:

``` python
STAGES[2:]
```

returns the `match`, `chains`, and `report` tuples.

The first two stages are skipped.

### Why `_, script, _`?

Each tuple has three elements:

``` python
(stage_name, script_name, output_name)
```

The underscore `_` is a conventional variable name used when a value is
not needed.

Here:

``` python
for _, script, _ in ...
```

means:

-   Ignore the stage name.
-   Store the script filename in `script`.
-   Ignore the expected output filename.

### Example

For the tuple:

``` python
("match", "incident_matcher.py", "master_report.json")
```

the variables become:

``` python
_ = "match"
script = "incident_matcher.py"
_ = "master_report.json"
```

The same `_` variable is assigned twice. The first value is immediately
replaced by the second, but neither value is used.

### The complete loop body

``` python
need(os.path.exists(script), f"{script} missing")
```

First, Python evaluates:

``` python
os.path.exists(script)
```

This checks whether the script file exists.

Then it calls `need()` with:

1.  The existence result.
2.  A message describing the missing script.

For example:

``` python
need(True, "incident_matcher.py missing")
```

If the file exists, it prints an OK message.

If it does not, it prints an error and sets `ok = False`.

------------------------------------------------------------------------

## 12. Check `config.py`

``` python
if start in ("scan", "enrich"):
```

This checks whether `start` equals either `"scan"` or `"enrich"`.

The expression:

``` python
start in ("scan", "enrich")
```

uses the membership operator `in`.

Examples:

``` python
"scan" in ("scan", "enrich")   # True
"match" in ("scan", "enrich")  # False
```

Why only these two stages?

Because the code assumes `config.py`, containing the NVD API key
configuration, is needed by scanning and enrichment.

The next line:

``` python
need(os.path.exists("config.py"), "config.py missing - needs NVD_API_KEY")
```

checks whether `config.py` exists.

If it is missing, preflight fails.

**Note:** This checks that the file exists. It does not verify that the
API key inside it is valid.

------------------------------------------------------------------------

## 13. Check whether Nmap is installed

``` python
if start == "scan":
```

This check runs only when the selected starting stage is `scan`.

Why?

Because the scanner requires Nmap, while later stages may not.

Next:

``` python
need(shutil.which("nmap") is not None, "nmap not installed - sudo apt install nmap")
```

Breakdown:

``` python
shutil.which("nmap")
```

Searches the system's `PATH` for the Nmap executable.

Possible results:

``` python
"/usr/bin/nmap"
```

or:

``` python
None
```

The expression:

``` python
shutil.which("nmap") is not None
```

checks whether a path was found.

If a path exists, the condition is `True`.

If the result is `None`, the condition is `False`.

The result is passed to `need()`.

------------------------------------------------------------------------

## 14. Check whether the Python Nmap package is installed

``` python
try: import nmap  # noqa
except ImportError: need(False, "python-nmap missing - pip install python-nmap")
```

This is a `try-except` block.

It attempts to import the Python package named `nmap`.

### `try`

``` python
try:
    import nmap
```

Python attempts to import the module.

If successful, execution continues.

### `except ImportError`

``` python
except ImportError:
```

If Python cannot find the module, it raises an `ImportError`.

The `except` block catches that particular error.

Then:

``` python
need(False, "python-nmap missing - pip install python-nmap")
```

The program explicitly passes `False` to `need()` because the package is
missing.

That causes the preflight status to become false.

### What does `# noqa` mean?

``` python
import nmap  # noqa
```

`# noqa` is a comment commonly understood by Python linting tools.

It tells certain linters to ignore a warning on that line.

It does not change how Python imports the module.

------------------------------------------------------------------------

## 15. Check whether `requests` is installed

``` python
if start in ("scan", "enrich"):
```

The `requests` package is checked only if the starting stage is `scan`
or `enrich`.

Then:

``` python
try: import requests  # noqa
except ImportError: need(False, "requests missing - pip install requests")
```

This works just like the earlier Nmap package check.

Python tries to import `requests`.

If the import fails, `need()` records the missing dependency.

The assumption here is that scanning and enrichment require `requests`.

------------------------------------------------------------------------

## 16. Check the incident dataset

``` python
if NAMES.index(start) <= NAMES.index("match"):
```

This checks whether the requested starting stage is at or before
`match`.

Let's evaluate it.

Suppose:

``` python
start = "match"
```

Then:

``` python
NAMES.index("match") <= NAMES.index("match")
```

becomes:

``` python
2 <= 2
```

Result:

``` python
True
```

For `chains`:

``` python
3 <= 2
```

Result:

``` python
False
```

So the condition is true for:

-   scan
-   enrich
-   match

And false for:

-   chains
-   report

Why?

The code assumes the incident matcher needs `incident_dataset.json`.

Next:

``` python
need(os.path.exists("incident_dataset.json"), "incident_dataset.json missing - matcher needs it")
```

Checks whether that dataset exists.

------------------------------------------------------------------------

## 17. Check the previous stage's output

``` python
if start != "scan":
```

`!=` means "not equal to".

The condition means:

"If the user is not starting from scan, execute the following code."

Why?

If the user starts from `enrich`, the scan output should already exist.

If the user starts from `match`, the enrichment output should already
exist.

And so on.

Next:

``` python
prev_out = STAGES[NAMES.index(start) - 1][2]
```

This is a very important line.

Let's assume:

``` python
start = "match"
```

First:

``` python
NAMES.index("match")
```

returns:

``` python
2
```

Then:

``` python
2 - 1
```

returns:

``` python
1
```

So the expression becomes:

``` python
STAGES[1][2]
```

Remember the tuple structure:

``` python
(stage_name, script_name, output_name)
```

Index `[2]` selects the third item.

Therefore:

``` python
STAGES[1][2]
```

returns:

``` text
scan_findings_enriched.json
```

That is the expected output of the stage immediately before `match`.

The next line:

``` python
need(os.path.exists(prev_out), f"{prev_out} missing - run an earlier stage first")
```

checks whether that previous output file exists.

For a `match` starting point, the program checks for:

``` text
scan_findings_enriched.json
```

If it is missing, the pipeline cannot safely start from `match`.

**Important limitation:** This checks only whether the previous output
file exists. It does not check whether all earlier outputs exist or
whether the file contains valid, current data.

------------------------------------------------------------------------

## 18. Return the preflight result

``` python
return ok
```

`return` sends a value back to the code that called the function.

If every check passed:

``` python
ok = True
```

The function returns `True`.

If any check failed:

``` python
ok = False
```

The function returns `False`.

The main function uses this returned value to decide whether execution
can continue.

------------------------------------------------------------------------

# Part D: The `main()` function

## 19. Define the main function

``` python
def main():
```

Defines a function named `main`.

This function contains the main workflow of the program:

1.  Read command-line arguments.
2.  Run preflight checks.
3.  Execute the selected stages.
4.  Check each stage's result.
5.  Finish when all stages pass.

------------------------------------------------------------------------

## 20. Create an ArgumentParser

``` python
ap = argparse.ArgumentParser()
```

This creates an `ArgumentParser` object.

The object is responsible for interpreting command-line arguments.

For example:

``` bash
python3 run_all.py 192.168.56.101
```

The parser will read the IP address supplied after the script name.

------------------------------------------------------------------------

## 21. Register the target argument

``` python
ap.add_argument("target", nargs="?", default=None)
```

This registers a positional argument named `target`.

Breakdown:

### `"target"`

The name assigned to the argument.

Later, you can access its value using:

``` python
a.target
```

### `nargs="?"`

Makes this positional argument optional.

The user can provide a target or omit it.

### `default=None`

If the user does not provide a target, its value becomes `None`.

Example:

Command:

``` bash
python3 run_all.py 192.168.56.101
```

Result:

``` python
a.target = "192.168.56.101"
```

Command:

``` bash
python3 run_all.py
```

Result:

``` python
a.target = None
```

### How does argparse get the value?

When you run:

``` bash
python3 run_all.py 192.168.56.101
```

Python makes the command-line arguments available through `sys.argv`.

Conceptually:

``` python
sys.argv = [
    "run_all.py",
    "192.168.56.101"
]
```

`argparse` reads this list by default.

It treats index `0` as the program name and parses the remaining values
according to the argument definitions registered using `add_argument()`.

------------------------------------------------------------------------

## 22. Register the `--start-at` argument

``` python
ap.add_argument("--start-at", choices=NAMES, default="scan")
```

This registers an optional named argument.

### `"--start-at"`

Unlike `target`, this argument is identified by a flag.

Example:

``` bash
python3 run_all.py --start-at match
```

### `choices=NAMES`

Only values contained in `NAMES` are accepted.

Your `NAMES` list is:

``` python
["scan", "enrich", "match", "chains", "report"]
```

Therefore, these are valid:

``` bash
python3 run_all.py --start-at scan
python3 run_all.py --start-at enrich
python3 run_all.py --start-at match
python3 run_all.py --start-at chains
python3 run_all.py --start-at report
```

This is invalid:

``` bash
python3 run_all.py --start-at testing
```

`argparse` displays an error because `testing` is not an allowed choice.

### `default="scan"`

If the user does not provide `--start-at`, the program starts from
`scan`.

For example:

``` bash
python3 run_all.py 192.168.56.101
```

produces:

``` python
a.start_at = "scan"
```

------------------------------------------------------------------------

## 23. Parse all arguments

``` python
a = ap.parse_args()
```

This is where `argparse` actually reads and processes the command-line
arguments.

It uses the argument definitions registered above.

For this command:

``` bash
python3 run_all.py 192.168.56.101 --start-at match
```

The parsed values are conceptually:

``` python
a.target = "192.168.56.101"
a.start_at = "match"
```

`a` is an `argparse.Namespace` object.

A Namespace stores the parsed arguments as attributes.

You can inspect them with:

``` python
print(a)
print(a.target)
print(a.start_at)
```

Example output:

``` text
Namespace(target='192.168.56.101', start_at='match')
192.168.56.101
match
```

Notice that `--start-at` becomes the attribute `start_at`, with the
hyphen converted to an underscore.

------------------------------------------------------------------------

## 24. Print the preflight heading

``` python
print("Preflight checks:")
```

Displays a heading before the requirements are checked.

It does not perform any validation itself.

------------------------------------------------------------------------

## 25. Call the preflight function

``` python
if not preflight(a.start_at):
```

This calls the previously defined `preflight()` function.

The value of `a.start_at` is passed into its parameter named `start`.

For example:

``` python
preflight("match")
```

The function checks the files and dependencies required for the selected
starting stage.

It returns either `True` or `False`.

The `not` operator reverses the returned Boolean.

Therefore:

-   If preflight returns `True`, `not True` is `False`, and the failure
    block is skipped.
-   If preflight returns `False`, `not False` is `True`, and the failure
    block executes.

------------------------------------------------------------------------

## 26. Stop if preflight fails

``` python
print("\nFix the [X] items above and re-run."); sys.exit(1)
```

There are two statements separated by a semicolon.

First:

``` python
print("\nFix the [X] items above and re-run.")
```

`\n` represents a newline.

It prints a blank line followed by the message.

Second:

``` python
sys.exit(1)
```

Terminates the program.

The number `1` is a non-zero exit status, conventionally indicating an
error.

Common convention:

  Exit code   Meaning
  ----------- ---------------------------------
  `0`         Successful completion
  Non-zero    Error or unsuccessful execution

The pipeline does not continue if preflight fails.

------------------------------------------------------------------------

# Part E: Executing the pipeline

## 27. The main `for` loop

``` python
for name, script, out in STAGES[NAMES.index(a.start_at):]:
```

This is the loop that executes the pipeline stages.

It has two important operations:

1.  Select the stages beginning at `a.start_at`.
2.  Unpack each stage tuple into `name`, `script`, and `out`.

Suppose:

``` python
a.start_at = "match"
```

Then:

``` python
NAMES.index("match")
```

returns:

``` python
2
```

So Python evaluates:

``` python
STAGES[2:]
```

The selected stages are:

``` text
match
chains
report
```

For each tuple:

-   `name` receives the stage name.
-   `script` receives the script filename.
-   `out` receives the expected output filename.

For the first iteration:

``` python
name = "match"
script = "incident_matcher.py"
out = "master_report.json"
```

For the second:

``` python
name = "chains"
script = "attack_paths.py"
out = "final_report.json"
```

For the third:

``` python
name = "report"
script = "report_generator.py"
out = "report.html"
```

------------------------------------------------------------------------

## 28. Print the stage heading

``` python
print(f"\n{'#'*60}\n# STAGE: {name}  ({script})\n{'#'*60}")
```

This is an f-string containing newline characters and a multiplication
expression.

Let's break it down.

### `'#'*60`

In Python, multiplying a string by an integer repeats it.

Example:

``` python
"#" * 5
```

Result:

``` text
#####
```

Therefore:

``` python
"#" * 60
```

produces 60 hash characters.

### `{name}`

Inserts the current stage name.

### `{script}`

Inserts the current Python script filename.

### `\n`

Creates line breaks.

For the scan stage, the printed heading looks like:

``` text

############################################################
# STAGE: scan  (scanner.py)
############################################################
```

This is for readable terminal output.

------------------------------------------------------------------------

## 29. Delete an old output file

``` python
if os.path.exists(out): os.remove(out)
```

This checks whether the expected output file already exists.

### First:

``` python
os.path.exists(out)
```

Checks whether the file exists.

### Then:

``` python
os.remove(out)
```

Deletes the file if it exists.

Why delete it?

Imagine `scanner.py` failed today, but yesterday's `scan_findings.json`
still exists.

Without deleting the old file, `run_all.py` might mistakenly treat
yesterday's file as today's output.

Deleting the old output prevents that particular stale-output problem.

The comment:

``` python
# never trust stale output
```

explains the author's intention.

**Caution:** The script deletes the expected output before running its
stage. Make sure that output file is generated data and does not contain
something you need to preserve.

------------------------------------------------------------------------

## 30. Construct the command

``` python
cmd = [sys.executable, script]
```

This creates a Python list representing the command that will execute
the current script.

### `sys.executable`

Returns the path of the Python interpreter currently running
`run_all.py`.

For example:

``` text
/usr/bin/python3
```

This is useful because the child script runs using the same Python
interpreter, including the same active virtual environment.

### `script`

Contains the current script's filename.

For the scan stage:

``` python
script = "scanner.py"
```

Therefore:

``` python
cmd = ["/usr/bin/python3", "scanner.py"]
```

This list is equivalent to the shell command:

``` bash
/usr/bin/python3 scanner.py
```

------------------------------------------------------------------------

## 31. Pass the target to the scanner

``` python
if name == "scan" and a.target: cmd.append(a.target)
```

This is where your target IP is passed to the child script.

There are two conditions.

### Condition 1

``` python
name == "scan"
```

Checks whether the current stage is the scan stage.

The target is passed only during scanning.

### Condition 2

``` python
a.target
```

Checks whether a target value was provided.

A non-empty string is considered truthy.

`None` is falsy.

### `and`

Both conditions must be true.

If both are true, this statement executes:

``` python
cmd.append(a.target)
```

The `append()` method adds an item to the end of a list.

Example:

Before:

``` python
cmd = ["/usr/bin/python3", "scanner.py"]
```

Target:

``` python
a.target = "192.168.56.101"
```

After:

``` python
cmd.append(a.target)
```

The list becomes:

``` python
cmd = [
    "/usr/bin/python3",
    "scanner.py",
    "192.168.56.101"
]
```

### What happens next?

The command is executed by `subprocess.call(cmd)`.

Conceptually, the child process receives:

``` python
sys.argv = [
    "scanner.py",
    "192.168.56.101"
]
```

Inside `scanner.py`, code such as:

``` python
import sys

target = sys.argv[1]
```

can retrieve the IP address.

**Important:** `run_all.py` does not directly assign the target to a
variable inside `scanner.py`. It passes the target as a command-line
argument when launching the separate process.

The scanner must read that argument itself.

Also, if no target is provided, `cmd.append()` is skipped. The scanner
then needs to handle its own default target, if one is implemented.

------------------------------------------------------------------------

## 32. Execute the child script

``` python
rc = subprocess.call(cmd)
```

This is the actual execution step.

`subprocess.call()` starts the command in a separate process and waits
for it to finish.

For example, if:

``` python
cmd = ["/usr/bin/python3", "scanner.py", "192.168.56.101"]
```

Python runs the equivalent of:

``` bash
/usr/bin/python3 scanner.py 192.168.56.101
```

When the child process finishes, `subprocess.call()` returns its exit
status.

That value is stored in:

``` python
rc
```

### What is an exit status?

A program can finish with an exit code.

Conventionally:

-   `0` means success.
-   A non-zero value indicates failure.

For example:

``` python
rc = 0
```

means the child script reported successful completion.

``` python
rc = 1
```

means it reported an error.

The exact non-zero code depends on the child program.

------------------------------------------------------------------------

## 33. Verify the stage succeeded

``` python
if rc != 0 or not os.path.exists(out):
```

This checks two possible failure conditions.

### Condition 1

``` python
rc != 0
```

Checks whether the child script returned a non-zero exit status.

### Condition 2

``` python
not os.path.exists(out)
```

Checks whether the expected output file is missing.

`or` means either condition being true is enough to enter the failure
block.

So the stage is considered failed if:

1.  The child script returned a non-zero exit status, OR
2.  The expected output file does not exist.

For example:

    `rc` Output exists?   Result
  ------ ---------------- --------
       0 Yes              Pass
       1 Yes              Fail
       0 No               Fail
       1 No               Fail

This is a useful safeguard because a script might exit without
generating the expected file.

**Limitation:** The check verifies only the exit code and file
existence. It does not validate the JSON structure, HTML content, or
freshness of the generated data.

------------------------------------------------------------------------

## 34. Print failure information and stop

``` python
print(f"\n[FAILED] Stage '{name}' did not produce {out}. Stopping.")
sys.exit(1)
```

If the stage failed:

-   The first statement prints which stage failed and which output was
    expected.
-   The second statement terminates the entire pipeline with exit status
    `1`.

Why stop?

Because later stages may depend on the output of the failed stage.

Running them anyway could create misleading or incomplete results.

------------------------------------------------------------------------

## 35. Print success information

``` python
print(f"[PASSED] {name} -> {out}")
```

If the stage passes both checks, the program prints a success message.

For example:

``` text
[PASSED] scan -> scan_findings.json
```

Then the `for` loop moves to the next stage.

This continues until every selected stage has been executed.

------------------------------------------------------------------------

## 36. Print the final success message

``` python
print("\nALL STAGES PASSED. Open report.html in your browser.")
```

This statement executes only if the loop finishes without encountering a
failure.

It prints the final message telling the user that all selected stages
passed.

If you started from `scan`, the complete pipeline should have generated
`report.html`.

If you started from a later stage, this message still appears after the
selected stages pass. The report file is expected to have been generated
by the final report stage.

------------------------------------------------------------------------

# Part F: Python entry-point check

## 37. The final two lines

``` python
if __name__ == "__main__":
    main()
```

These lines control when `main()` is executed.

### What is `__name__`?

`__name__` is a special variable that Python sets for every module.

When a Python file is executed directly:

``` bash
python3 run_all.py
```

Python sets:

``` python
__name__ = "__main__"
```

Therefore, the condition becomes true:

``` python
if "__main__" == "__main__":
```

Python then executes:

``` python
main()
```

### What if another Python file imports it?

Suppose another file contains:

``` python
import run_all
```

In that situation, Python normally sets:

``` python
run_all.__name__ = "run_all"
```

The condition is false, so `main()` is not automatically executed just
because the module was imported.

This makes the file reusable as a module without immediately launching
the pipeline.

------------------------------------------------------------------------

# Part G: Complete execution walkthrough

## 38. Example 1: Run the complete pipeline

Command:

``` bash
python3 run_all.py 192.168.56.101
```

### Step 1: Parse arguments

The parsed values are:

``` python
a.target = "192.168.56.101"
a.start_at = "scan"
```

`scan` is the default because no `--start-at` option was supplied.

### Step 2: Run preflight

The program checks the required scripts, configuration, Nmap, Python
packages, and incident dataset.

### Step 3: Select stages

``` python
STAGES[NAMES.index("scan"):]
```

Selects all five stages.

### Step 4: Execute scan

The command list becomes:

``` python
[
    "/usr/bin/python3",
    "scanner.py",
    "192.168.56.101"
]
```

### Step 5: Execute enrichment

The command becomes:

``` python
[
    "/usr/bin/python3",
    "enricher.py"
]
```

No target is appended.

### Step 6: Execute matching

``` python
[
    "/usr/bin/python3",
    "incident_matcher.py"
]
```

### Step 7: Execute attack-path analysis

``` python
[
    "/usr/bin/python3",
    "attack_paths.py"
]
```

### Step 8: Generate report

``` python
[
    "/usr/bin/python3",
    "report_generator.py"
]
```

Each script must return exit code `0` and create its expected output.

------------------------------------------------------------------------

## 39. Example 2: Start from the match stage

Command:

``` bash
python3 run_all.py --start-at match
```

Parsed values:

``` python
a.target = None
a.start_at = "match"
```

The selected stages are:

``` text
match
chains
report
```

The preflight function checks that the previous stage's expected output
exists:

``` text
scan_findings_enriched.json
```

The pipeline then runs:

``` bash
python3 incident_matcher.py
python3 attack_paths.py
python3 report_generator.py
```

It does not run the scanner or enricher.

This is useful when you have already completed the earlier stages and
want to rerun the later ones.

------------------------------------------------------------------------

# Part H: Complete target journey

## 40. How does the target travel through the program?

Suppose you execute:

``` bash
python3 run_all.py 192.168.56.101
```

The target follows this path:

### Step 1: Terminal

You provide:

``` text
192.168.56.101
```

### Step 2: Python's argument list

Conceptually:

``` python
sys.argv = [
    "run_all.py",
    "192.168.56.101"
]
```

### Step 3: Argument parsing

``` python
a = ap.parse_args()
```

Now:

``` python
a.target = "192.168.56.101"
```

### Step 4: Construct command

``` python
cmd = [sys.executable, script]
```

For the scan stage:

``` python
cmd = ["/usr/bin/python3", "scanner.py"]
```

### Step 5: Append target

``` python
cmd.append(a.target)
```

Now:

``` python
cmd = [
    "/usr/bin/python3",
    "scanner.py",
    "192.168.56.101"
]
```

### Step 6: Launch scanner

``` python
rc = subprocess.call(cmd)
```

The child process starts with the target as a command-line argument.

### Step 7: Scanner reads the target

Inside `scanner.py`, provided it is implemented to read positional
arguments:

``` python
import sys

target = sys.argv[1]
```

Now the scanner can use:

``` python
target = "192.168.56.101"
```

### Important distinction

`run_all.py` passes the target only to `scanner.py`.

The other scripts are launched without the target argument. They are
expected to use files generated by previous stages.

------------------------------------------------------------------------

# Part I: Important Python concepts revision

## 41. Concepts used in this file

  --------------------------------------------------------------------------------
  Concept                 Example from your code           Purpose
  ----------------------- -------------------------------- -----------------------
  Import                  `import os`                      Use a module

  List                    `STAGES = [...]`                 Store multiple items

  Tuple                   `("scan", "scanner.py", ...)`    Store related values

  List comprehension      `[s[0] for s in STAGES]`         Build a list concisely

  Function                `def main():`                    Define reusable logic

  Parameter               `def preflight(start):`          Receive a value

  Boolean                 `ok = True`                      Store true/false

  Nested function         `def need(cond, msg):`           Define a function
                                                           inside another

  `nonlocal`              `nonlocal ok`                    Modify an enclosing
                                                           function variable

  Conditional             `if start == "scan":`            Make decisions

  Membership              `start in ("scan", "enrich")`    Check membership

  List slicing            `STAGES[2:]`                     Select part of a list

  Indexing                `STAGES[1][2]`                   Access an element

  Tuple unpacking         `for name, script, out in ...`   Assign tuple values to
                                                           variables

  f-string                `f"{name}"`                      Insert variables into
                                                           strings

  `try-except`            `try: import nmap`               Handle exceptions

  Command-line parsing    `ap.parse_args()`                Read user arguments

  List append             `cmd.append(a.target)`           Add an item to a list

  Subprocess              `subprocess.call(cmd)`           Launch another program

  Return                  `return ok`                      Send a value back

  Exit                    `sys.exit(1)`                    Stop the program
  --------------------------------------------------------------------------------

------------------------------------------------------------------------

# Part J: A few important limitations in the current code

Understanding what the code does also means understanding what it does
**not** guarantee.

1.  **The target default is not defined in `run_all.py`.** If no target
    is supplied, `a.target` is `None`. Any default target must be
    handled inside `scanner.py` or elsewhere.

2.  **The target is passed only to the scan stage.** The other scripts
    receive no target command-line argument.

3.  **Preflight checks the immediately previous output only.** It does
    not verify every earlier stage's output when restarting from a later
    stage.

4.  **Output existence is not content validation.** A file can exist but
    still be empty, malformed, or incomplete.

5.  **The output is deleted before its stage runs.** This avoids
    accepting an old file as the new result, but means the previous
    output is lost if the stage fails.

6.  **The program assumes the scripts are in the current working
    directory.** The filenames are relative paths. Running `run_all.py`
    from a different directory may cause file checks or script execution
    to fail.

7.  **A file's existence does not prove that it is current.** In
    particular, the previous stage's output might be left over from an
    older run.

------------------------------------------------------------------------

# Final mental model

Think of `run_all.py` as a project manager.

-   `STAGES` tells it what work exists.
-   `NAMES` provides the list of stage names.
-   `preflight()` checks whether the required resources are available.
-   `argparse` reads the user's instructions.
-   `main()` controls the execution.
-   `subprocess.call()` launches each worker script.
-   Exit codes and expected output files determine whether each stage
    passed.
-   `sys.exit(1)` stops the pipeline when something fails.

The overall flow is:

``` text
                 USER COMMAND
                      |
                      v
               ARGUMENT PARSING
                      |
                      v
                PREFLIGHT CHECK
                      |
                      v
              SELECT STARTING STAGE
                      |
                      v
                BUILD COMMAND
                      |
                      v
          PASS TARGET TO SCANNER ONLY
                      |
                      v
             EXECUTE CHILD SCRIPT
                      |
                      v
            CHECK EXIT CODE + OUTPUT
                      |
               +------+------+
               |             |
             FAILED         PASSED
               |             |
               v             v
           STOP PIPELINE   NEXT STAGE
                             |
                             v
                       FINAL REPORT
```

**The three most important lines to remember:**

``` python
a = ap.parse_args()
```

Reads and parses the user's command-line arguments.

``` python
cmd.append(a.target)
```

Adds the target IP to the scanner command.

``` python
rc = subprocess.call(cmd)
```

Executes the scanner or whichever script belongs to the current stage.
