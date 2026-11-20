import json


def render(report):
    return json.dumps(report, ensure_ascii=False, indent=2)
