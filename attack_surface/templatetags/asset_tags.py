import json

from django import template

register = template.Library()


@register.filter
def evidence_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2)
