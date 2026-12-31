"""Select and verify one extended Ginkgo spec outside the conformance ledger."""
import argparse
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan  # noqa: E402


def verify(name, report, log):
    if not log.splitlines() or log.splitlines()[-1] != "EXIT=0":
        raise ValueError("Ginkgo did not exit successfully")
    suites = list(report.iter("testsuite"))
    if len(suites) != 1:
        raise ValueError("expected one Ginkgo suite")
    suite = suites[0]
    props = {p.get("name"): p.get("value") for p in suite.findall("properties/property")}
    if props.get("SuiteSucceeded") != "true" or props.get("SpecialSuiteFailureReason"):
        raise ValueError("suite did not succeed")
    if any(next(report.iter(tag), None) is not None for tag in ("error", "failure")):
        raise ValueError("JUnit contains a failure")
    target = "[It] " + name
    cases = [tc for tc in suite.findall("testcase") if tc.get("name", "").startswith("[It] ")]
    matches = [tc for tc in cases if tc.get("name") == target]
    if len(matches) != 1 or matches[0].get("status") != "passed" or matches[0].find("skipped") is not None:
        raise ValueError("expected exactly one passing result for " + name)
    if any(tc.get("name") != target and tc.get("status") != "skipped" for tc in cases):
        raise ValueError("another spec ran outside the requested scope")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("results", type=Path, nargs="?")
    args = parser.parse_args()
    if not args.name.startswith("[sig-") or "[Conformance]" in args.name or args.name.splitlines() != [args.name]:
        parser.error("expected a single extended spec name")
    if args.results is None:
        print(plan.focus_regex([args.name]))
        return
    try:
        verify(args.name, ET.parse(args.results / "junit_01.xml"),
               (args.results / "ginkgo.log").read_text(errors="replace"))
    except (OSError, ValueError, ET.ParseError) as exc:
        parser.error(str(exc))
    print("Extended spec passed: " + args.name)


if __name__ == "__main__":
    main()
