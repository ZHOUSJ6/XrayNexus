"""Validate Clash YAML from stdin without printing client credentials."""
import sys
import yaml


def validate(data):
    config = yaml.safe_load(data)
    proxies = config["proxies"]
    count = 0
    for proxy in proxies:
        if "support-x25519mlkem768" in proxy:
            raise ValueError("misplaced flag")
        if "reality-opts" not in proxy:
            continue
        opts = proxy["reality-opts"]
        if not opts.get("public-key") or opts.get("support-x25519mlkem768") is not True:
            raise ValueError("invalid REALITY options")
        count += 1
    if not count:
        raise ValueError("no REALITY nodes")
    return count


if __name__ == "__main__":
    try:
        count = validate(sys.stdin.buffer.read())
    except (yaml.YAMLError, KeyError, ValueError, TypeError, AttributeError):
        sys.exit("FAIL: expected a nonempty REALITY subscription with valid options")
    print(f"PASS: {count} REALITY nodes")
