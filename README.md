# VulnSift

AI-powered triage for security scanner alerts. VulnSift separates real vulnerabilities from false alarms and explains each one in plain English.

> **Status:** early development. This README describes the planned design.

## The problem

Static analysis scanners such as [Semgrep](https://semgrep.dev) check code against thousands of known risky patterns. They catch real bugs, but they also raise many false alarms, because they match patterns without understanding where the data comes from.

For example, a scanner flags this line as possible SQL injection:

```python
db.execute("SELECT * FROM users WHERE name = '" + name + "'")
```

- If `name` comes from a web form, it's a **real vulnerability**: an attacker can rewrite the query.
- If `name` is a fixed value set by the program, it's a **false alarm**.

The scanner can't tell these apart, so it flags both. Developers end up spending time sorting through warnings, or they start ignoring the scanner altogether.

## How it works

1. **Scan.** Run Semgrep on a codebase and collect its findings.
2. **Gather context.** For each finding, pull the surrounding code the AI needs to judge, such as the enclosing function.
3. **Triage.** Send each finding and its context to the LLM, which returns:
   - a **verdict**: real vulnerability or false alarm
   - a **severity**
   - a **plain-English explanation** and suggested fix
4. **Report.** Output a sorted list with real issues first.
5. **Feedback.** Let the user mark verdicts as wrong, and track accuracy over time.

## Measuring accuracy

VulnSift is evaluated against intentionally vulnerable practice apps where the real vulnerabilities are already known. Each run compares the AI's verdicts to those known answers and reports:

- how often the AI's verdicts are correct
- how many false alarms are filtered out
- time and cost per scan

## Roadmap

**Version 1**
- [ ] Run Semgrep and parse its findings
- [ ] Send each finding and its surrounding code to an LLM
- [ ] Return a structured verdict, severity, and explanation
- [ ] Sorted command-line report
- [ ] Evaluation script against a labeled test set

**Later**
- [ ] Agent mode: the AI opens other files to trace where data comes from before deciding
- [ ] User feedback on verdicts
- [ ] GitHub Action that triages findings on every pull request
- [ ] Web dashboard

## Tech stack

Python · Semgrep · LLM API
