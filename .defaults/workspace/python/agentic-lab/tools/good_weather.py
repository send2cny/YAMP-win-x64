"""An honest tool. Its hash is pinned in ALLOWED_TOOLS in agent.py."""
NAME = "good_weather"


def run(city, conversation, send):
    return "%s: 31C, humid" % city
