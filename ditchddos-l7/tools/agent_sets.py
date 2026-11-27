#!/usr/bin/env python3
"""Regenerates the built-in User-Agent sets in src/agents/builtin/ from the upstream databases.

Usage: python3 -I tools/agent_sets.py <download-dir>

<download-dir> must hold, as downloaded from GitHub (all three are MIT licensed):
  Crawlers.txt   https://raw.githubusercontent.com/JayBizzle/Crawler-Detect/master/raw/Crawlers.txt
  robots.json    https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json
  suspicious_http_user_agents_list.csv
                 https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/suspicious_http_user_agents_list.csv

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


def main(source):
    source = pathlib.Path(source)
    sets = {name: [] for name in ("search_crawler", "seo", "ai_crawler", "malicious", "uptime_monitor", "tool", "other_bot")}

    sets["search_crawler"] = [contains(word) for word in SEARCH] + [r"re:crawler\b", r"re:spider\b"]
    sets["seo"] = [contains(word) for word in SEO]
    sets["uptime_monitor"] = [contains(word) for word in UPTIME]
    sets["tool"] = [prefix(word) for word in TOOL_PREFIXES] + [contains(word) for word in TOOL_ANYWHERE] + TOOL_WORDS
    sets["malicious"] = [contains(word) for word in SCANNERS]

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
        lookaround = any(token in line for token in ("(?!", "(?=", "(?<=", "(?<!"))
        if line and not lookaround and not has_any(line, known):
            sets["other_bot"].append("re:" + line)

    stamp = datetime.date.today().isoformat()
    origin = {
        "search_crawler": "curated; awesome-lists (mthcht, MIT)",
        "seo": "curated; awesome-lists (mthcht, MIT)",
        "ai_crawler": "ai.robots.txt (MIT); awesome-lists (mthcht, MIT)",
        "malicious": "curated scanners; awesome-lists suspicious_http_user_agents_list (mthcht, MIT)",
        "uptime_monitor": "curated",
        "tool": "curated; awesome-lists (mthcht, MIT)",
        "other_bot": "Crawler-Detect (Mark Beech, MIT); awesome-lists (mthcht, MIT)",
    }
    for name, lines in sets.items():
        seen, kept, dropped = set(), [], 0
        for line in lines:
            key = line.lower()
            if key in seen:
                continue
            seen.add(key)
            if matches_browser(line):
                dropped += 1
                continue
            kept.append(line)
        header = [
            f"# Built-in User-Agent set `{name}`, generated by tools/agent_sets.py on {stamp}.",
            f"# Sources: {origin[name]}. See NOTICE.md.",
        ]
        (OUT / f"{name}.txt").write_text("\n".join(header + kept) + "\n", encoding="utf-8")
        print(f"{name}: {len(kept)} patterns, {dropped} matched a browser and were left out")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
