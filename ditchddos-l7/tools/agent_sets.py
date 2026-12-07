#!/usr/bin/env python3
"""Regenerates the built-in User-Agent sets in src/agents/builtin/ from the upstream databases.

Usage: python3 -I tools/agent_sets.py <download-dir>

<download-dir> must hold, as downloaded from GitHub (isbot is released under the Unlicense, the
others under the MIT License):
  Crawlers.txt   https://raw.githubusercontent.com/JayBizzle/Crawler-Detect/master/raw/Crawlers.txt
  robots.json    https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json
  suspicious_http_user_agents_list.csv
                 https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/suspicious_http_user_agents_list.csv
  well-known-bots.json
                 https://raw.githubusercontent.com/arcjet/well-known-bots/main/well-known-bots.json
  bad-user-agents.list
                 https://raw.githubusercontent.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker/master/_generator_lists/bad-user-agents.list
  patterns.json  https://raw.githubusercontent.com/omrilotan/isbot/main/src/patterns.json

Lines use the set file grammar of src/agents/pattern.rs: a glob matched against the whole
User-Agent without regard to case, where `*` stands for any run of characters, or `re:` and a
regular expression that may match anywhere. A pattern that matches a browser in BROWSERS is left
out; the daemon drops such patterns again when it loads the sets, so this is only a first pass.
"""

import csv
import datetime
import json
import pathlib
import re
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "src" / "agents" / "builtin"

# Keep in step with BROWSER_AGENTS in src/agents/mod.rs.
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; 2201116SG Build/TKQ1.221114.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.86 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Android 14; Mobile; rv:132.0) Gecko/132.0 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/132.0 Mobile/15E148 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/480.0.0.40.109;FBBV/650000000;FBDV/iPhone15,2;FBMD/iPhone;FBSN/iOS;FBSV/17.5;FBSS/3;FBID/phone;FBLC/pl_PL;FBOP/5]",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240905.003; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.86 Mobile Safari/537.36 Instagram 352.0.0.38.100 Android",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 YaBrowser/24.10.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; U; Android 13; pl-pl; Redmi Note 12 Build/TKQ1.221114.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/112.0.5615.136 Mobile Safari/537.36 XiaoMi/MiuiBrowser/14.15.0-gn",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) discord/1.0.9171 Chrome/128.0.6613.186 Electron/32.2.7 Safari/537.36",
    "Mozilla/5.0 (SMART-TV; Linux; Tizen 7.0) AppleWebKit/537.36 (KHTML, like Gecko) 7.0 TV Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
]

SEARCH = """googlebot google-inspectiontool googleother storebot-google adsbot-google mediapartners-google
feedfetcher-google bingbot bingpreview msnbot adidxbot duckduckbot baiduspider yandexbot yandeximages
yandexmobilebot applebot slurp facebookexternalhit facebookcatalog twitterbot linkedinbot pinterestbot
petalbot seznambot yeti sogou exabot qwantbot qwantify mojeekbot yisouspider 360spider coccocbot daumoa
telegrambot whatsapp discordbot slackbot slack-imgproxy redditbot skypeuripreview embedly iframely""".split()

SEO = [
    "ahrefsbot", "ahrefssiteaudit", "semrushbot", "siteauditbot", "splitsignalbot", "mj12bot", "dotbot",
    "rogerbot", "blexbot", "dataforseobot", "serpstatbot", "seokicks", "screaming frog seo spider",
    "sitebulb", "barkrowler", "linkdexbot", "seobilitybot", "seolyzer", "megaindex", "siteimprove",
    "deepcrawl", "lumar", "oncrawl", "contentkingapp", "ryte", "sistrix", "xovibot", "linkpadbot",
    "backlinkcrawler", "spbot", "seostar", "seositecheckup", "woorank", "rankflex", "seoscanners",
]

UPTIME = [
    "uptimerobot", "better uptime", "betteruptime", "betterstack", "hetrixtools", "pingdom", "statuscake",
    "site24x7", "freshping", "uptime-kuma", "uptimebot", "checkly", "nodeping", "updown.io", "montastic",
    "uptime.com", "pingadmin", "amazon-route53-health-check-service", "googlestackdrivermonitoring",
    "newrelicpinger", "datadogsynthetics", "elb-healthchecker", "kube-probe", "zabbix", "check_http",
    "pingometer", "uptimia", "ohdear", "oh dear", "cronitor", "uptimeobserver", "upptime", "wormly",
    "host-tracker", "internetvista", "monibot", "gatus", "hyperping", "uptrends", "dotcom-monitor",
    "monitis", "alertsite", "catchpoint",
]

# Matched from the start of the User-Agent, where libraries and command line tools name themselves.
TOOL_PREFIXES = [
    "curl/", "wget/", "libcurl", "python-requests", "python-urllib", "python-httpx", "python/", "aiohttp/",
    "urllib3/", "go-http-client", "go-resty", "okhttp", "axios/", "node-fetch", "undici", "node/",
    "got (", "superagent", "needle/", "apache-httpclient", "java/", "jakarta commons-httpclient",
    "httpie/", "scrapy/", "guzzlehttp", "php/", "php-curl-class", "ruby", "faraday", "rest-client",
    "http.rb", "typhoeus", "mechanize", "lwp::simple", "libwww-perl", "http::lite", "http_request2",
    "reqwest", "hyper/", "deno/", "bun/", "dart/", "postmanruntime", "insomnia", "aria2", "colly",
    "cpp-httplib", "cpprestsdk", "restsharp", "unirest", "ureq", "isahc", "vert.x", "akka-http",
    "winhttp", "powershell", "windowspowershell", "httpx", "fasthttp", "resty", "feign",
]
# Anywhere in the User-Agent, as the classifier before these sets matched them.
TOOL_ANYWHERE = [
    "python-requests", "python-urllib", "python-httpx", "aiohttp", "go-http-client", "libwww-perl",
    "okhttp", "node-fetch", "apache-httpclient", "httpie", "scrapy", "headlesschrome", "phantomjs",
    "windowspowershell",
]
TOOL_WORDS = [r"re:\bcurl/", r"re:\bwget/", r"re:\baxios/", r"re:\bjava/"]

SCANNERS = """sqlmap nuclei nikto nmap masscan zgrab wpscan gobuster dirbuster feroxbuster ffuf acunetix
nessus openvas whatweb""".split()

EXISTING_AI = """gptbot chatgpt-user oai-searchbot claudebot claude-web anthropic-ai perplexitybot
perplexity-user bytespider ccbot amazonbot meta-externalagent cohere-ai""".split()


def glob_escape(text):
    """A literal that holds `*` cannot be written as a glob, so it becomes a regex."""
    return None if "*" in text else text


def contains(word):
    word = word.strip()
    return f"*{word}*" if glob_escape(word) else "re:" + re.escape(word)


def prefix(word):
    return f"{word}*" if glob_escape(word) else "re:^" + re.escape(word)


def glob_to_python(glob):
    return re.compile("^" + ".*".join(re.escape(part) for part in glob.split("*")) + "$", re.I | re.S)


def matcher(line):
    if line.startswith("re:"):
        try:
            return re.compile(line[3:], re.I)
        except re.error:
            return None
    return glob_to_python(line)


def matches_browser(line):
    compiled = matcher(line)
    if compiled is None:
        return True
    return any(compiled.search(agent) for agent in BROWSERS)


def literal_of(glob):
    return glob.replace("*", "").lower()


def has_any(text, words):
    text = text.lower()
    return any(word.lower() in text for word in words)


# well-known-bots categories, strictest first, since the first one an entry has decides its set.
WELL_KNOWN = [
    ("botnet", "malicious"),
    ("ai", "ai_crawler"),
    ("ai-agent", "ai_crawler"),
    ("monitor", "uptime_monitor"),
    ("optimizer", "seo"),
    ("search-engine", "search_crawler"),
    ("preview", "search_crawler"),
    ("social", "search_crawler"),
    ("tool", "tool"),
    ("programmatic", "tool"),
]
# The strictest category an agent falls into wins, so a broad pattern in these sets must not catch a
# crawler or monitor that a domain lets through.
STRICT = ("malicious", "other_bot", "tool")
LENIENT = ("search_crawler", "seo", "ai_crawler", "uptime_monitor")


# Agents of lenient bots that must keep their category, in case well-known-bots holds no sample of
# them. Keep in step with the antibot and agents tests.
LENIENT_SAMPLES = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
    "Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot; help@moz.com)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
    "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)",
    "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
    "Mozilla/5.0 (compatible; Pingdom.com_bot_version_1.4_(http://www.pingdom.com/))",
]


def related(literal, words):
    """A name that holds one of the words, or is part of one, as `semrush` is of `semrushbot`."""
    literal = literal.lower()
    return any(word.lower() in literal or (len(literal) >= 5 and literal in word.lower()) for word in words)


def has_lookaround(line):
    return any(token in line for token in ("(?!", "(?=", "(?<=", "(?<!"))


def well_known(source):
    """Patterns by set, and sample agents of the bots that sit in a lenient set."""
    bots = json.loads((source / "well-known-bots.json").read_text(encoding="utf-8"))
    found = {}
    lenient_agents = []
    for bot in bots:
        categories = bot.get("categories", [])
        target = next((name for category, name in WELL_KNOWN if category in categories), "other_bot")
        pattern = bot.get("pattern", {})
        # A forbidden pattern carves exceptions out, which a set line cannot express.
        if pattern.get("forbidden"):
            continue
        if target in LENIENT:
            lenient_agents += bot.get("instances", {}).get("accepted", [])
        for regex in pattern.get("accepted", []):
            if not has_lookaround(regex):
                found.setdefault(target, []).append("re:" + regex)
    return found, lenient_agents


def bad_bot_blocker(source):
    """Escaped names that nginx matches between word boundaries."""
    lines = []
    for line in (source / "bad-user-agents.list").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and len(re.sub(r"\\(.)", r"\1", line)) >= 4:
            lines.append(r"re:(?:\b)" + line + r"(?:\b)")
    return lines


def isbot(source):
    patterns = json.loads((source / "patterns.json").read_text(encoding="utf-8"))
    return ["re:" + pattern for pattern in patterns if not has_lookaround(pattern)]


def main(source):
    source = pathlib.Path(source)
    sets = {name: [] for name in ("search_crawler", "seo", "ai_crawler", "malicious", "uptime_monitor", "tool", "other_bot")}

    sets["search_crawler"] = [contains(word) for word in SEARCH] + [r"re:crawler\b", r"re:spider\b"]
    sets["seo"] = [contains(word) for word in SEO]
    sets["uptime_monitor"] = [contains(word) for word in UPTIME]
    sets["tool"] = [prefix(word) for word in TOOL_PREFIXES] + [contains(word) for word in TOOL_ANYWHERE] + TOOL_WORDS
    sets["malicious"] = [contains(word) for word in SCANNERS]
    # Chosen by hand, so they keep their place even where a lenient bot's sample agent matches them.
    curated = {line.lower() for lines in sets.values() for line in lines}

    robots = json.loads((source / "robots.json").read_text(encoding="utf-8"))
    ai_names = [name for name in robots if not name.startswith("__") and "*" not in name and len(name) >= 3]
    sets["ai_crawler"] = [contains(name) for name in sorted(set(ai_names) | set(EXISTING_AI), key=str.lower)]

    known = SEARCH + SEO + UPTIME + TOOL_PREFIXES + TOOL_ANYWHERE + ai_names + EXISTING_AI
    with (source / "suspicious_http_user_agents_list.csv").open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            glob = re.sub(r"\*+", "*", row["http_user_agent"].strip().replace("\\ ", " "))
            literal = literal_of(glob)
            if row["metadata_fp_risk"].strip().lower() not in ("none", "low") or len(literal) < 5:
                continue
            if has_any(literal, ai_names + EXISTING_AI):
                sets["ai_crawler"].append(glob)
            elif has_any(literal, SEO):
                sets["seo"].append(glob)
            elif has_any(literal, SEARCH):
                sets["search_crawler"].append(glob)
            elif has_any(literal, UPTIME):
                sets["uptime_monitor"].append(glob)
            elif has_any(literal, [word.rstrip("/(") for word in TOOL_PREFIXES + TOOL_ANYWHERE]):
                sets["tool"].append(glob)
            elif row["metadata_category"] == "Bots & Vulnerability Scanner" and re.search(
                r"(bot|crawl|spider|archiv|fetch|index)", literal
            ):
                sets["other_bot"].append(glob)
            else:
                sets["malicious"].append(glob)

    for line in (source / "Crawlers.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        # The daemon's regex engine has no look-around.
        if line and not has_lookaround(line) and not has_any(line, known):
            sets["other_bot"].append("re:" + line)

    found, lenient_agents = well_known(source)
    lenient_agents += LENIENT_SAMPLES
    added = {name: list(lines) for name, lines in found.items()}
    for line in bad_bot_blocker(source):
        literal = re.sub(r"\\(.)", r"\1", line[len("re:(?:\\b)"):-len("(?:\\b)")])
        # A name that holds a known one decides first; only then a name that is part of one, SEO
        # before AI, since ai.robots.txt lists SemrushBot-OCOB beside the SEO crawler SemrushBot.
        if has_any(literal, ai_names + EXISTING_AI):
            added.setdefault("ai_crawler", []).append(line)
        elif has_any(literal, SEO) or related(literal, SEO):
            added.setdefault("seo", []).append(line)
        elif related(literal, ai_names + EXISTING_AI):
            added.setdefault("ai_crawler", []).append(line)
        elif not related(literal, SEARCH + UPTIME):
            added.setdefault("malicious", []).append(line)
    added.setdefault("other_bot", []).extend(isbot(source))
    for name, lines in added.items():
        sets[name] += [line for line in lines if matcher(line) is not None]

    stamp = datetime.date.today().isoformat()
    origin = {
        "search_crawler": "curated; awesome-lists (mthcht, MIT); well-known-bots (MIT)",
        "seo": "curated; awesome-lists (mthcht, MIT); well-known-bots (MIT); nginx-ultimate-bad-bot-blocker (MIT)",
        "ai_crawler": "ai.robots.txt (MIT); awesome-lists (mthcht, MIT); well-known-bots (MIT); nginx-ultimate-bad-bot-blocker (MIT)",
        "malicious": "curated scanners; awesome-lists suspicious_http_user_agents_list (mthcht, MIT); well-known-bots (MIT); nginx-ultimate-bad-bot-blocker (MIT)",
        "uptime_monitor": "curated; well-known-bots (MIT)",
        "tool": "curated; awesome-lists (mthcht, MIT); well-known-bots (MIT)",
        "other_bot": "Crawler-Detect (Mark Beech, MIT); awesome-lists (mthcht, MIT); well-known-bots (MIT); isbot (Unlicense)",
    }
    for name, lines in sets.items():
        seen, kept, dropped, lenient = set(), [], 0, 0
        for line in lines:
            key = line.lower()
            if key in seen:
                continue
            seen.add(key)
            if matches_browser(line):
                dropped += 1
                continue
            if name in STRICT and key not in curated and any(matcher(line).search(agent) for agent in lenient_agents):
                lenient += 1
                continue
            kept.append(line)
        header = [
            f"# Built-in User-Agent set `{name}`, generated by tools/agent_sets.py on {stamp}.",
            f"# Sources: {origin[name]}. See NOTICE.md.",
        ]
        (OUT / f"{name}.txt").write_text("\n".join(header + kept) + "\n", encoding="utf-8")
        print(f"{name}: {len(kept)} patterns; left out {dropped} that matched a browser, {lenient} a lenient bot")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
