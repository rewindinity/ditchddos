"""Runs inside the guest of bgp-lab.sh.

  bad (198.18.0.2, AS 64511)  --+
                                +-- isp (192.0.2.1, AS 64496) == 100 Mbit/s == node (192.0.2.2, AS 64512)
  web (198.51.100.2)          --+
The node owns 203.0.113.0/24 and 2001:db8:10::/48.
"""

import http.server
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

BIN = "/opt/ditchddos/bin"
KEY = "0123456789abcdef0123456789abcdef0123456789abcdef"
OWN4, OWN6 = "203.0.113.0/24", "2001:db8:10::/48"
MITIGATION = {"suggested", "starting", "active", "stopping"}
failures = 0
os.environ["PATH"] = f"{BIN}:/usr/bin"


def sh(command, check=True):
    done = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(f"{command}: {done.stderr.strip()}")
    return done.stdout


def check(what, good, detail=""):
    global failures
    if not good:
        failures += 1
    print(f"{'ok  ' if good else 'FAIL'} {what}{'' if good else f' {detail}'}")
    return good


def wait(what, condition, seconds=30, detail=lambda: ""):
    started = time.time()
    while time.time() - started < seconds:
        if condition():
            return check(f"{what} ({time.time() - started:.0f} s)", True)
        time.sleep(0.25)
    return check(what, False, f"not within {seconds} s {detail()}")


def network():
    for name in ("isp", "bad", "web"):
        sh(f"ip netns add {name}; ip -n {name} link set lo up")
    sh("sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")
    sh("ip netns exec isp sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 "
       "net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")
    links = (("bad", "b0", "198.18.0", "2001:db8:bad"), ("web", "w0", "198.51.100", "2001:db8:eb"))
    for name, port, v4, v6 in links:
        sh(f"ip link add {port} netns isp type veth peer name eth0 netns {name}")
        sh(f"ip -n isp addr add {v4}.1/24 dev {port}; ip -n isp addr add {v6}::1/64 dev {port} nodad")
        sh(f"ip -n {name} addr add {v4}.2/24 dev eth0; ip -n {name} addr add {v6}::2/64 dev eth0 nodad")
        sh(f"ip -n isp link set {port} up; ip -n {name} link set eth0 up")
        sh(f"ip -n {name} route add default via {v4}.1; ip -n {name} -6 route add default via {v6}::1")
    sh("ip link add up0 type veth peer name d0 netns isp")
    sh("ip addr add 192.0.2.2/30 dev up0; ip addr add 2001:db8:ff::2/64 dev up0 nodad; ip link set up0 up")
    sh("ip -n isp addr add 192.0.2.1/30 dev d0; ip -n isp addr add 2001:db8:ff::1/64 dev d0 nodad")
    sh("ip -n isp link set d0 up")
    sh("ip route add default via 192.0.2.1; ip -6 route add default via 2001:db8:ff::1")
    # The node answers for every address of its networks.
    sh(f"ip route add local {OWN4} dev lo; ip -6 route add local {OWN6} dev lo")
    sh("sysctl -qw net.ipv6.ip_nonlocal_bind=1")
    sh(f"ip -n isp route add {OWN4} via 192.0.2.2; ip -n isp -6 route add {OWN6} via 2001:db8:ff::2")
    # A full queue counted in packets loses small ones like large ones, as a switch port does.
    sh("ip netns exec isp tc qdisc add dev d0 root handle 1: tbf rate 100mbit burst 64k limit 1m; "
       "ip netns exec isp tc qdisc add dev d0 parent 1:1 handle 2: prio priomap "
       "1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1; ip netns exec isp tc qdisc add dev d0 parent 2:2 pfifo limit 100")
    # Routers send their own protocols first, which is how BGP outlives a full link.
    sh("ip netns exec isp tc filter add dev d0 parent 2: protocol ip u32 match ip dsfield 0xc0 0xfc flowid 2:1")
    sh("ip netns exec isp nft 'add table inet fs; add chain inet fs forward "
       "{ type filter hook forward priority 0; }'")
    sh(f"{BIN}/ditchddos-xdp attach -B -o {BIN}/ditchddos_kern.o up0")


# ---- the attacker

class Flood:
    """Kernel pktgen in `bad`, paced so that it is always well over the link."""

    def __init__(self, first, last, sport, size=1000, pps=30000):
        self.six = ":" in first
        mac = sh("ip netns exec isp cat /sys/class/net/b0/address").strip()
        self.pg("kpktgend_0", "rem_device_all", "add_device eth0")
        lines = ["count 0", "clone_skb 0", f"pkt_size {size}", f"ratep {pps}", f"dst_mac {mac}",
                 "udp_dst_min 1024", "udp_dst_max 65000", "flag UDPDST_RND",
                 f"udp_src_min {sport}", f"udp_src_max {sport}"]
        if self.six:
            lines += [f"dst6_min {first}", f"dst6_max {last}", "src6 2001:db8:bad::66", "flag IPDST_RND"]
        else:
            lines += [f"dst_min {first}", f"dst_max {last}", "src_min 198.18.0.3",
                      "src_max 198.18.0.250", "flag IPDST_RND", "flag IPSRC_RND"]
        self.pg("eth0", *lines)
        self.runner = subprocess.Popen(
            "echo start | ip netns exec bad tee /proc/net/pktgen/pgctrl", shell=True,
            stdout=subprocess.DEVNULL)

    @staticmethod
    def pg(name, *lines):
        for line in lines:
            sh(f"echo '{line}' | ip netns exec bad tee /proc/net/pktgen/{name}")

    def stop(self):
        sh("echo stop | ip netns exec bad tee /proc/net/pktgen/pgctrl")
        self.runner.wait()


def served(address="203.0.113.80", tries=20):
    """Share of the visitor's requests that are answered within a second."""
    host = f"[{address}]" if ":" in address else address
    runs = [subprocess.Popen(
        ["ip", "netns", "exec", "web", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
         "--max-time", "1", "-H", "Host: lab.test", f"http://{host}:8080/"],
        stdout=subprocess.PIPE, text=True) for _ in range(tries) if not time.sleep(0.05)]
    return sum(run.communicate()[0] == "200" for run in runs) / tries


# ---- the provider

class Bird:
    name = "bird"

    def __init__(self, flowspec=True, password=None):
        flow = """
  flow4 { table f4; import all; export none; };
  flow6 { table f6; import all; export none; };""" if flowspec else ""
        secret = f'password "{password}";' if password else ""
        config = f"""
log "/tmp/bird.log" all;
router id 192.0.2.1;
flow4 table f4;
flow6 table f6;
protocol device {{}}
protocol kernel {{ ipv4 {{ import none; export all; }}; }}
protocol kernel {{ ipv6 {{ import none; export all; }}; }}
protocol bgp ditchddos {{
  local 192.0.2.1 as 64496;
  neighbor 192.0.2.2 as 64512;
  passive; error wait time 1,2; {secret}
  ipv4 {{ import filter {{
    if net = {OWN4} then accept;
    if net ~ [ {OWN4}{{32,32}} ] && (65535,666) ~ bgp_community then {{ dest = RTD_BLACKHOLE; accept; }}
    reject; }}; export none; }};
  ipv6 {{ import filter {{
    if net = {OWN6} then accept;
    if net ~ [ {OWN6}{{128,128}} ] && (65535,666) ~ bgp_community then {{ dest = RTD_BLACKHOLE; accept; }}
    reject; }}; export none; }};{flow}
}}
"""
        with open("/tmp/bird.conf", "w") as out:
            out.write(config)
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", "isp", f"{BIN}/bird", "-f", "-c", "/tmp/bird.conf", "-s", "/tmp/bird.ctl"],
            stderr=open("/tmp/bird.err", "a"))
        self.done = threading.Event()
        self.shim = threading.Thread(target=self.filter_by_flowspec, daemon=True)
        self.shim.start()

    def ctl(self, command):
        return sh(f"{BIN}/birdc -s /tmp/bird.ctl {command}", check=False)

    def up(self):
        return "Established" in self.ctl("show protocols")

    def blackholes(self):
        return set(re.findall(r"^blackhole (\S+)", sh(
            "ip -n isp route show type blackhole; ip -n isp -6 route show type blackhole"), re.M))

    def rules(self):
        """[(flow, bytes per second or None)] as BIRD holds them."""
        found = []
        for table in ("f4", "f6"):
            for part in re.split(r"(?=flow[46] \{)", self.ctl(f"show route table {table} all")):
                flow = re.match(r"flow[46] \{(.*?)\}", part)
                rate = re.search(r"\(generic, 0x8006\w*, 0x(\w+)\)", part)
                if flow:
                    speed = struct.unpack(">f", bytes.fromhex(rate[1].zfill(8)))[0] if rate else None
                    found.append((flow[1].strip(), speed))
        return found

    def filter_by_flowspec(self):
        """BIRD only passes FlowSpec on; a hardware router would filter by it, here nftables does."""
        before = None
        while not self.done.wait(0.3):
            rules = self.rules()
            if rules == before:
                continue
            before = rules
            script = "flush chain inet fs forward\n"
            # The most specific destination decides, as RFC 8955 orders the rules.
            for flow, speed in sorted(rules, key=lambda rule: -int(re.search(r"/(\d+)", rule[0])[1])):
                script += f"add rule inet fs forward {nft_match(flow)} "
                script += ("accept" if speed is None else "drop" if speed == 0
                           else f"limit rate over {int(speed / 1000)} kbytes/second drop") + "\n"
            done = subprocess.run(["ip", "netns", "exec", "isp", "nft", "-f", "-"], input=script,
                                  text=True, capture_output=True)
            if done.returncode:
                print("NOTE shim:", done.stderr.replace("\n", " "), script)

    def stop(self):
        self.done.set()
        self.shim.join()
        self.process.terminate()
        self.process.wait()
        sh("ip netns exec isp nft flush chain inet fs forward")


def nft_match(flow):
    out = []
    six = ":" in flow
    for part in filter(None, (part.strip() for part in flow.split(";"))):
        if part.startswith("dst "):
            out.append(f"{'ip6' if six else 'ip'} daddr {part[4:].split()[0]}")
        elif match := re.match(r"(?:proto|next header) (?:= )?(\d+)", part):
            out.append(f"meta l4proto {match[1]}")
        elif match := re.match(r"sport (?:= )?(\d+)", part):
            out.append(f"udp sport {match[1]}")
        else:
            raise RuntimeError(f"the shim does not know `{part}`")
    return " ".join(out)


# ---- the node

class Node:
    def __init__(self, upstream, base="/tmp/node", api=9443, http=8080, args=("--waf-only",), **settings):
        os.makedirs(f"{base}/site", exist_ok=True)
        with open(f"{base}/site/index.html", "w") as out:
            out.write("hello")
        self.base, self.api, self.args = base, api, args
        self.config = {
            "node_id": base.split("/")[-1],
            "listeners": {"http_bind": f"[::]:{http}", "https_bind": "127.0.0.1:0"},
            "metrics": {"enabled": False},
            "cluster": {"api_key": KEY, "api_bind": f"127.0.0.1:{api}"},
            "notifications": {"attack_detection": {
                "start_after_secs": 3, "end_after_secs": 10, "xdp_min_pps": 5000}},
            "defense": {
                "link": {"interfaces": ["up0"], "capacity_mbps": 100, "alarm_after_secs": 2,
                         "clear_after_secs": 5},
                "carpet": {"enabled": True, "min_mbps": 30, "min_pps": 5000},
                "escalation": {"mode": "enforce", "step_up_after_secs": 5, "step_down_after_secs": 10},
                "upstream": {
                    "mode": "enforce", "own_networks": [OWN4, OWN6],
                    "never": ["203.0.113.80", "2001:db8:10::80"],
                    "methods": ["flowspec", "blackhole"], "next_method_after_secs": 10, "ttl_secs": 60,
                    "bgp": {"local_as": 64512, "router_id": "192.0.2.2", "hold_time_secs": 9,
                            "next_hop_v6": "2001:db8:ff::2",
                            "peers": [{"address": "192.0.2.1", "remote_as": 64496}]},
                    **upstream},
            },
            **settings,
            "domains": [{
                "domain": "lab.test", "tls": {"mode": "none"},
                "mode": {"type": "static", "root_dir": f"{base}/site"},
                "waf": {"anti_bot": {"cli_tools_action": "pass"},
                        "ip_whitelist": ["198.51.100.2", "2001:db8:eb::/64"]},
            }],
        }
        self.start()

    def start(self):
        with open(f"{self.base}/config.json", "w") as out:
            json.dump(self.config, out)
        self.log = open("/tmp/node.log", "a")
        self.process = subprocess.Popen(
            [f"{BIN}/ditchddos", *self.args, "--base-dir", self.base], stdout=self.log, stderr=self.log,
            env={**os.environ, "NO_COLOR": "1", "RUST_LOG": "warn,ditchddos_l7=info"})
        for _ in range(100):
            if self.process.poll() is not None:
                break
            try:
                self.report()
                return
            except (OSError, KeyError):
                time.sleep(0.1)
        raise RuntimeError("the node did not start: " + sh("tail -n 5 /tmp/node.log"))

    def call(self, path, body=None):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.api}/cluster/v1/{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def report(self):
        return self.call("report")[1]["defense"]

    def live(self, *states):
        return [m for m in self.report()["mitigations"] if m["state"] in (states or MITIGATION)]

    def step(self):
        return next((rung["step"] for rung in self.report()["steps"] if rung["domain"] is None), "observe")

    def link(self):
        return self.report()["links"][0]["state"]

    def summary(self):
        report = self.report()
        return json.dumps({key: report[key] for key in ("mitigations", "peers", "floods", "steps", "changes")})[:1800]

    def stop(self, how=signal.SIGTERM):
        self.process.send_signal(how)
        self.process.wait(20)
        self.log.close()

    def forget(self):
        sh(f"rm -rf {self.base}/state")


def session(node, router):
    wait("the BGP session comes up", lambda: router.up() and node.report()["peers"][0]["state"] == "established",
         20, lambda: str(node.report()["peers"]) + sh("tail -n 3 /tmp/bird.log", check=False))


# ---- scenarios

def scenario_flowspec():
    router, node = Bird(), Node({})
    session(node, router)
    check("visitors are served in peace", served() == 1)
    check("no rule in peace", router.rules() == [] and not node.live())
    for family, first, last, visitor in (
            ("IPv4", "203.0.113.1", "203.0.113.254", "203.0.113.80"),
            ("IPv6", "2001:db8:10::1", "2001:db8:10::fff", "2001:db8:10::80")):
        flood = Flood(first, last, 53)
        started = time.time()
        time.sleep(2)
        print(f"NOTE {family}: {served(visitor):.0%} of the visitors served while the link is full")
        wait(f"{family}: the flood is seen as one on the whole network",
             lambda: any(f["network"] == (OWN4 if family == "IPv4" else OWN6) for f in node.report()["floods"]),
             20, node.summary)
        wait(f"{family}: a FlowSpec rule for DNS answers reaches the router",
             lambda: any("sport" in flow and "53" in flow and speed == 0 for flow, speed in router.rules()),
             40, lambda: f"{router.rules()} {node.summary()}")
        check(f"{family}: with one that lets the untouchable address through",
              any(speed is None and visitor in flow for flow, speed in router.rules()), router.rules())
        print(f"NOTE {family}: rules {router.rules()} {time.time() - started:.0f} s after the attack began")
        wait(f"{family}: the link has room again", lambda: node.link() == "ok", 20, node.summary)
        share = served(visitor)
        check(f"{family}: visitors are served while the attack goes on", share >= 0.95, f"{share:.0%}")
        check(f"{family}: the node is on the last step", node.step() == "upstream", node.step())
        flood.stop()
        wait(f"{family}: the rule is withdrawn by itself", lambda: router.rules() == [], 100, node.summary)
        wait(f"{family}: the node steps back to observing", lambda: node.step() == "observe", 60, node.summary)
    print("NOTE steps:", ", ".join(f"{c['from']}>{c['to']} {json.dumps(c['reason'])}"
                                   for c in reversed(node.report()["changes"])))
    node.stop()
    node.forget()
    router.stop()


def scenario_blackhole():
    """A provider without FlowSpec, and MD5 on the session."""
    router = Bird(flowspec=False, password="lab-secret")
    node = Node({"bgp": {"local_as": 64512, "router_id": "192.0.2.2", "hold_time_secs": 9,
                         "next_hop_v6": "2001:db8:ff::2",
                         "peers": [{"address": "192.0.2.1", "remote_as": 64496, "password": "lab-secret"}]}})
    session(node, router)
    for victim, visitor in (("203.0.113.10", "203.0.113.80"), ("2001:db8:10::10", "2001:db8:10::80")):
        flood = Flood(victim, victim, 4000)
        wait(f"{victim} is blackholed", lambda: router.blackholes() == {victim}, 40,
             lambda: f"{router.blackholes()} {node.summary()}")
        wait("the link has room again", lambda: node.link() == "ok", 20, node.summary)
        share = served(visitor)
        check("the other addresses are served", share >= 0.95, f"{share:.0%}")
        check("the attacked one is not", served(victim, 3) == 0)
        print("NOTE changes:", json.dumps(node.report()["changes"][:2]), json.dumps(node.live()[:1])[:600])
        for active in node.live():
            status, reply = node.call("defense", {"action": "withdraw", "id": active["id"], "by": "lab"})
            check("an operator withdraws it", status == 200, reply)
        flood.stop()
        wait("the route is gone", lambda: not router.blackholes(), 20, node.summary)
        check("the address is served again", served(victim) >= 0.95)
        wait("the node steps back", lambda: node.step() == "observe", 60, node.summary)
    flood = Flood("203.0.113.80", "203.0.113.80", 4000)
    wait("an attack on an address on the `never` list reaches the last step",
         lambda: node.step() == "upstream", 40, node.summary)
    time.sleep(12)
    check("and that address is never blackholed", not router.blackholes(), node.summary())
    flood.stop()
    for target, why in (("203.0.113.80", "never"), ("198.51.100.2", "own"), ("203.0.113.0/24", "network")):
        status, _ = node.call("defense", {"action": "start", "method": "blackhole", "target": target, "by": "lab"})
        check(f"a blackhole for {target} by hand is refused ({why})", status in (400, 422), status)
    node.stop()
    node.forget()
    router.stop()


def dropping(router):
    return any(speed == 0 for _, speed in router.rules())


def scenario_failures():
    router, node = Bird(), Node({"mode": "suggest", "ttl_secs": 600})
    session(node, router)
    flood = Flood("203.0.113.1", "203.0.113.254", 53)
    wait("a request is suggested", lambda: node.live("suggested"), 40, node.summary)
    time.sleep(3)
    check("nothing is announced before it is approved", router.rules() == [])
    node.call("defense", {"action": "approve", "id": node.live("suggested")[0]["id"], "by": "lab"})
    wait("approved, it is announced", lambda: dropping(router), 10, node.summary)

    router.stop()
    wait("the node sees that the session is gone",
         lambda: node.report()["peers"][0]["state"] != "established", 20, node.summary)
    router = Bird()
    session(node, router)
    wait("the rule is announced again to a router that restarted", lambda: dropping(router), 10)

    node.stop(signal.SIGKILL)
    wait("a node that dies takes its rules along", lambda: router.rules() == [], 15)
    node.start()
    session(node, router)
    wait("after its restart the rule is back", lambda: dropping(router), 15, node.summary)
    # A frozen node keeps the connection open and says nothing.
    node.process.send_signal(signal.SIGSTOP)
    wait("a node that hangs loses its rules after the hold time", lambda: router.rules() == [], 20)
    node.process.send_signal(signal.SIGCONT)
    session(node, router)
    wait("and gets them back", lambda: dropping(router), 15, node.summary)
    node.stop()
    wait("a clean stop withdraws them", lambda: router.rules() == [], 5)
    flood.stop()
    node.forget()
    router.stop()


class Provider(http.server.BaseHTTPRequestHandler):
    """An API that drops traffic to one address, as hosting providers offer."""
    routes, calls, broken = {}, [], 0

    def answer(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Provider.calls.append(("POST", self.headers["Authorization"], body))
        if Provider.broken:
            Provider.broken -= 1
            return self.answer(503, {})
        key = f"r/{len(Provider.calls)}"
        Provider.routes[key] = body["ip"]
        sh(f"ip -n isp route add blackhole {body['ip']}")
        self.answer(201, {"result": {"id": key}})

    def do_DELETE(self):
        key = self.path.split("/")[-1].replace("%2F", "/")
        Provider.calls.append(("DELETE", self.headers["Authorization"], key))
        if key not in Provider.routes:
            return self.answer(404, {})
        sh(f"ip -n isp route del blackhole {Provider.routes.pop(key)}")
        self.answer(200, {})

    def log_message(self, *_):
        pass


def scenario_http():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8900), Provider)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    headers = {"Authorization": "Bearer lab"}
    Provider.broken = 1
    node = Node({"methods": ["http"], "bgp": None, "http": [{
        "name": "provider", "capture": "result.id", "single_address": True,
        "start": {"method": "POST", "url": "http://127.0.0.1:8900/block", "headers": headers,
                  "body": '{"ip": "{address}", "why": "{reason}"}'},
        "stop": {"method": "DELETE", "url": "http://127.0.0.1:8900/block/{captured}", "headers": headers}}]},
                allow_private_outbound=True)
    flood = Flood("203.0.113.10", "203.0.113.10", 4000)
    wait("the provider's API is asked, again after a 503", lambda: list(Provider.routes.values()) == ["203.0.113.10"],
         60, lambda: f"{Provider.calls} {node.summary()}")
    wait("the link has room again", lambda: node.link() == "ok", 20, node.summary)
    check("the other addresses are served", served() >= 0.95)
    check("with the key", all(auth == "Bearer lab" for _, auth, _ in Provider.calls))
    flood.stop()
    wait("the block is lifted by itself", lambda: not Provider.routes, 100, lambda: f"{Provider.calls} {node.summary()}")
    node.stop()
    node.forget()
    server.shutdown()


def scenario_gobgp():
    if not os.path.exists(f"{BIN}/gobgpd"):
        print("SKIP GoBGP: GOBGP_DIR is not set")
        return
    families = "".join(f'''
    [[neighbors.afi-safis]]
      [neighbors.afi-safis.config]
        afi-safi-name = "{name}"''' for name in ("ipv4-unicast", "ipv6-unicast", "ipv4-flowspec", "ipv6-flowspec"))
    with open("/tmp/gobgp.toml", "w") as out:
        out.write(f'''[global.config]
  as = 4200000001
  router-id = "192.0.2.1"
[[neighbors]]
  [neighbors.config]
    peer-as = 4200000002
    neighbor-address = "192.0.2.2"
  [neighbors.transport.config]
    passive-mode = true{families}
''')
    daemon = subprocess.Popen(["ip", "netns", "exec", "isp", f"{BIN}/gobgpd", "-f", "/tmp/gobgp.toml"],
                              stdout=open("/tmp/gobgp.log", "w"), stderr=subprocess.STDOUT)
    rib = lambda family: sh(f"ip netns exec isp {BIN}/gobgp global rib -a {family}", check=False)
    node = Node({"mode": "suggest", "bgp": {
        "local_as": 4200000002, "router_id": "192.0.2.2", "next_hop_v6": "2001:db8:ff::2",
        "blackhole_communities": ["65535:666", "4200000001:666:1"],
        "peers": [{"address": "192.0.2.1", "remote_as": 4200000001}]}})
    wait("GoBGP: the session with 32-bit AS numbers comes up",
         lambda: node.report()["peers"][0]["state"] == "established", 40, lambda: sh("tail -n 3 /tmp/gobgp.log"))
    ids = []
    for request in (
            {"method": "blackhole", "target": "203.0.113.10"},
            {"method": "blackhole", "target": "2001:db8:10::10"},
            {"method": "flowspec", "target": "203.0.113.0/24", "matches": {"kind": "udp_from", "port": 53}},
            {"method": "flowspec", "target": "2001:db8:10::/48", "matches": {"kind": "fragment"}},
            {"method": "flowspec", "target": "203.0.113.20", "matches": {"kind": "tcp_syn"}, "rate_mbps": 8}):
        status, reply = node.call("defense", {"action": "start", "by": "lab", **request})
        if check(f"GoBGP: {request['method']} for {request['target']} is taken", status == 200, reply):
            ids.append(reply["id"])
    for family, needles in (("ipv4", ("203.0.113.10/32", "blackhole", "4200000001:666:1")),
                            ("ipv6", ("2001:db8:10::10/128", "blackhole")),
                            ("ipv4-flowspec", ("203.0.113.0/24", "53", "discard", "203.0.113.20/32", "1000000")),
                            ("ipv6-flowspec", ("2001:db8:10::/48", "fragment", "discard"))):
        wait(f"GoBGP: {family} holds what was asked", lambda: all(needle in rib(family) for needle in needles),
             10, lambda: rib(family))
    for request in ids:
        node.call("defense", {"action": "withdraw", "id": request, "by": "lab"})
    wait("GoBGP: all of it is withdrawn", lambda: all(
        "not in table" in rib(f) for f in ("ipv4", "ipv6", "ipv4-flowspec", "ipv6-flowspec")), 10,
         lambda: rib("ipv4") + rib("ipv4-flowspec"))
    check("GoBGP: the session never fell", node.report()["peers"][0]["state"] == "established")
    node.stop()
    node.forget()
    daemon.terminate()
    daemon.wait()


def scenario_shared_bans():
    """A panel with two workers. What one bans for an attack, the other bans too."""
    print("NOTE the workers share one kernel, so only the first runs XDP")
    calm = {"mode": "off"}
    shared = {"shared_bans": {"mode": "enforce"}}
    first = Node(calm, "/tmp/edge-1")
    second = Node(calm, "/tmp/edge-2", 9543, 8081, ("--waf-only", "--no-xdp"))
    os.makedirs("/tmp/panel", exist_ok=True)
    with open("/tmp/panel/config.json", "w") as out:
        json.dump({"node_id": "panel", "listeners": {"panel_bind": "127.0.0.1:8998"},
                   "metrics": {"enabled": False}, "defense": shared,
                   "cluster": {"api_key": KEY, "sync_interval_secs": 5,
                               "worker_nodes": ["http://127.0.0.1:9443", "http://127.0.0.1:9543"]},
                   "domains": first.config["domains"]}, out)
    panel = subprocess.Popen([f"{BIN}/ditchddos", "--panel-only", "--base-dir", "/tmp/panel"],
                             stdout=open("/tmp/panel.log", "w"), stderr=subprocess.STDOUT,
                             env={**os.environ, "NO_COLOR": "1"})
    wait("the panel hands the setting to both", lambda: all(
        node.report()["shared_bans"]["mode"] == "enforce" for node in (first, second)), 30)

    def visit(source, port, path="/", space="bad"):
        return sh(f"ip netns exec {space} curl -s -o /dev/null -w '%{{http_code}}' --max-time 2 --interface {source} "
                  f"-H 'Host: lab.test' http://203.0.113.80:{port}{path}", check=False)

    for last in (3, 4):
        sh(f"ip -n bad addr add 198.18.0.{last}/24 dev eth0")
    check("both serve a new client", visit("198.18.0.3", 8080) == visit("198.18.0.3", 8081) == "200")
    check("the second bans a scanner", visit("198.18.0.3", 8081, "/.env") == "403")
    wait("which the first then drops in XDP", lambda: visit("198.18.0.3", 8080) == "000", 15)
    bans = first.call("xdp/bans")[1]
    print("NOTE the ban on the first:", json.dumps([b for b in bans["bans"] if b["ip"] == "198.18.0.3"])[:500])
    check("the first bans another", visit("198.18.0.4", 8080, "/.env") == "403")
    wait("which the second takes over", lambda: any(
        ban["ip"] == "198.18.0.4" for ban in second.call("xdp/bans")[1]["bans"]), 15,
         lambda: json.dumps(second.call("xdp/bans")[1])[:600])
    until = int(time.time()) + 600
    status, reply = second.call("shared-bans", [
        {"ip": ip, "expires_at": until, "rule": "path:sensitive-file", "node": "edge-9"}
        for ip in ("192.0.2.2", "198.18.0.5")])
    check("a node's own address is never banned by another", status == 200 and
          second.report()["shared_bans"]["refused_protected"] == 1, f"{reply} {second.report()['shared_bans']}")
    check("nothing went round in circles", first.report()["shared_bans"]["offered"] == 1
          and second.report()["shared_bans"]["offered"] == 1,
          [node.report()["shared_bans"] for node in (first, second)])
    panel.terminate()
    panel.wait()
    for node in (first, second):
        node.stop()
    sh(f"{BIN}/ditchddos-xdp flush all", check=False)


def scenario_mixed():
    """Visitors while three attacks run at once, all of them within the link."""
    node = Node({"mode": "off"})
    loadgen = f"{BIN}/loadgen --mode http --host lab.test --target 203.0.113.80:8080"

    def visitors():
        before = [int(n) for n in open("/proc/stat").readline().split()[1:9]]
        out = sh(f"ip netns exec web {loadgen} --connections 20 --interval-ms 20 --duration 12 --timeout-ms 1000")
        spent = [int(n) - old for n, old in zip(open("/proc/stat").readline().split()[1:9], before)]
        print(f"NOTE cpu {1 - (spent[3] + spent[4]) / sum(spent):.0%} {out.strip()[:300]}")
        ok = int(re.search(r"\bs200=(\d+)", out)[1])
        return ok, float(re.search(r"p99_ms=([\d.]+)", out)[1]) if "p99_ms=" in out else 0

    calm, _ = visitors()
    # SYN from anywhere, UDP to every address and a crawler that opens a connection per request.
    attacks = [subprocess.Popen(f"ip netns exec bad {command}", shell=True, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL) for command in (
        "timeout 25 hping3 -S -p 8080 -i u50 --rand-source -q 203.0.113.80",
        f"timeout 25 {loadgen} --connections 100 --fresh --path '/?a=1' --duration 25")]
    flood = Flood("203.0.113.1", "203.0.113.254", 4000, size=500, pps=8000)
    time.sleep(8)
    busy, _ = visitors()
    flood.stop()
    for attack in attacks:
        attack.wait()
    check("visitors get at least 90% of their usual answers under a mixed attack", busy >= 0.9 * calm, f"{busy} of {calm}")
    print("NOTE steps:", json.dumps(node.report()["steps"]))
    node.stop()
    node.forget()


def scenario_anycast():
    """The node announces its networks for as long as it works, and nothing else routes to it."""
    sh(f"ip -n isp route del {OWN4}; ip -n isp -6 route del {OWN6}")
    router = Bird()
    node = Node({"mode": "off"}, ha={"anycast": {"networks": [OWN4, OWN6], "next_hop_v6": "2001:db8:ff::2"}})

    def routes():
        return {net for net, six in ((OWN4, ""), (OWN6, "-6"))
                if sh(f"ip -n isp {six} route show {net}").strip()}

    def tool(command):
        return sh(f"{BIN}/ditchddos --base-dir {node.base} ha {command}", check=False)

    def both():
        return routes() == {OWN4, OWN6}

    session(node, router)
    wait("both networks are announced", both, 15, lambda: router.ctl("show route all"))
    check("visitors reach the node over them", served() >= 0.95 and served("2001:db8:10::80") >= 0.95)
    check("its status says so", "announced" in tool("status"), tool("status"))
    tool("drain")
    wait("a drained node withdraws them", lambda: not routes(), 5)
    check("but goes on serving", node.report() is not None)
    node.stop()
    node.start()
    session(node, router)
    time.sleep(3)
    check("it stays drained after a restart", not routes())
    tool("resume")
    wait("back in service, it announces them again", both, 10)
    gone = {}
    watch = threading.Thread(target=lambda: gone.update(at=next(
        time.time() for _ in iter(int, 1) if not routes() or time.sleep(0.05))))
    watch.start()
    node.stop()
    stopped = time.time()
    watch.join(5)
    check("a clean stop withdraws them before the node is gone", gone.get("at", stopped) < stopped,
          f"{gone} {stopped}")
    node.start()
    session(node, router)
    wait("a new start announces them", both, 15)
    node.stop(signal.SIGKILL)
    wait("a node that dies takes them along", lambda: not routes(), 15)
    node.forget()
    router.stop()
    sh(f"ip -n isp route replace {OWN4} via 192.0.2.2; ip -n isp -6 route replace {OWN6} via 2001:db8:ff::2")


def scenario_vrrp():
    """Two nodes behind closed XDP firewalls share an address through keepalived."""
    if not os.path.exists(f"{BIN}/keepalived"):
        print("SKIP keepalived is not here: set KEEPALIVED_DIR")
        return
    sh("ip link add lan type bridge; ip link set lan up; ip netns add cli; ip -n cli link set lo up")
    hosts = {"cli": 9, "one": 1, "two": 2}
    for name, last in hosts.items():
        if name != "cli":
            sh(f"ip netns add {name}; ip -n {name} link set lo up")
        sh(f"ip link add l-{name} type veth peer name eth0 netns {name}; ip link set l-{name} master lan up")
        sh(f"ip -n {name} addr add 10.20.0.{last}/24 dev eth0; "
           f"ip -n {name} addr add 2001:db8:20::{last}/64 dev eth0 nodad; ip -n {name} link set eth0 up")
    nodes = {}

    def start(name):
        base, last = f"/tmp/ha-{name}", hosts[name]
        os.makedirs(f"{base}/site", exist_ok=True)
        with open(f"{base}/site/index.html", "w") as out:
            out.write(name)
        with open(f"{base}/config.json", "w") as out:
            json.dump({
                "node_id": name, "setup_completed": True, "metrics": {"enabled": False},
                "listeners": {"http_bind": "[::]:8080", "https_bind": "127.0.0.1:0"},
                "xdp": {"firewall": {"mode": "allow_selected", "ssh_port": 22}},
                "ha": {"vrrp": {"addresses": ["10.20.0.100/24", "2001:db8:20::100/64"], "interface": "eth0",
                                "router_id": 51, "priority": 150 - last, "source": f"10.20.0.{last}",
                                "peers": [f"10.20.0.{3 - last}"]}},
                "domains": [{"domain": "lab.test", "tls": {"mode": "none"},
                             "mode": {"type": "static", "root_dir": f"{base}/site"},
                             "waf": {"anti_bot": {"cli_tools_action": "pass"}}}]}, out)
        # Each has pinned maps of its own.
        nodes[name] = subprocess.Popen(
            ["ip", "netns", "exec", name, "sh", "-c",
             f"mount -t bpf bpf /sys/fs/bpf && ditchddos-xdp attach -B -o {BIN}/ditchddos_kern.o eth0 && "
             f"exec ditchddos --waf-only --base-dir {base}"],
            stdout=open("/tmp/node.log", "a"), stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"})

    def tool(name, command):
        return sh(f"ip netns exec {name} ditchddos --base-dir /tmp/ha-{name} ha {command}", check=False)

    def holders(address="10.20.0.100"):
        return [name for name in ("one", "two") if f" {address}/" in sh(f"ip -n {name} addr show dev eth0")]

    def ask(address="10.20.0.100", port=8080):
        host = f"[{address}]" if ":" in address else address
        return sh(f"ip netns exec cli curl -s --max-time 0.5 -H 'Host: lab.test' http://{host}:{port}/; echo =$?",
                  check=False).strip()

    def moved(what, name, seconds=15):
        started, answer = time.time(), ""
        while time.time() - started < seconds and answer != f"{name}=0":
            answer = ask()
        check(f"{what} (answered again after {time.time() - started:.1f} s)", answer == f"{name}=0",
              f"{answer} {holders()} " + sh("grep -vE 'ARP|Advert' /tmp/keepalived-one.log | tail -n 25", check=False))
        check("  over IPv6 as well", any(ask("2001:db8:20::100") == f"{name}=0" or time.sleep(0.3)
                                         for _ in range(20)), ask("2001:db8:20::100"))
        time.sleep(4)
        check("  and one node alone holds the address", holders() == [name] == holders("2001:db8:20::100"), holders())

    guards = []
    for name in ("one", "two"):
        start(name)
    for name in ("one", "two"):
        wait(f"{name} works", lambda: "takes traffic" in tool(name, "status"), 20)
        with open(f"/tmp/{name}.conf", "w") as out:
            out.write(tool(name, "keepalived"))
        guards.append(subprocess.Popen(
            ["ip", "netns", "exec", name, "keepalived", "-n", "-l", "-D", "-P", "-f", f"/tmp/{name}.conf",
             "-p", f"/run/k-{name}.pid", "-r", f"/run/v-{name}.pid"],
            stdout=open(f"/tmp/keepalived-{name}.log", "w"), stderr=subprocess.STDOUT))
        time.sleep(4)
    moved("the first node holds the address", "one", 20)
    check("the firewall is closed on both", all(
        ask(f"10.20.0.{last}", 9999) == "=28" for last in (1, 2)), ask("10.20.0.1", 9999))
    nodes["one"].kill()
    nodes["one"].wait()
    moved("after a crash the other one takes over", "two")
    start("one")
    wait("the first works again", lambda: "takes traffic" in tool("one", "status"), 20)
    time.sleep(6)
    check("and leaves the address where it is", holders() == ["two"], holders())
    tool("two", "drain")
    moved("a drained node hands it over", "one")
    tool("two", "resume")
    time.sleep(5)
    sh("ip link set l-one down")
    started = time.time()
    while ask() != "two=0" and time.time() - started < 15:
        pass
    check(f"a node cut off from the network is replaced ({time.time() - started:.1f} s)", ask() == "two=0", ask())
    for process in (*guards, *nodes.values()):
        process.terminate()
        process.wait()


def main():
    network()
    only = set(filter(None, os.environ.get("ONLY", "").split(",")))
    for name, scenario in list(globals().items()):
        if not name.startswith("scenario_") or (only and name[9:] not in only):
            continue
        print(f"== {name[9:]}")
        before = failures
        try:
            scenario()
        except Exception as error:
            check(f"{name[9:]} ran to its end", False, repr(error))
            sh("echo stop | ip netns exec bad tee /proc/net/pktgen/pgctrl; pkill -x ditchddos; pkill -x bird; pkill -x gobgpd",
               check=False)
            time.sleep(2)
        if failures > before:
            for log in ("node", "bird"):
                for line in sh(f"tail -n 25 /tmp/{log}.log", check=False).splitlines():
                    print(f"LOG {log}: {line[:400]}")
    print(f"NOTE {failures} failed")
    sys.exit(failures > 0)


main()
