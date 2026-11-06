// Names of the XDP drop counters, by the slot names the nodes report.
const DROP_NAMES = {
  malformed: "Malformed packets",
  ditchddos: "Bans from the WAF",
  ratelimit: "Bans from rate limits",
  manual: "Manual bans",
  manual_block: "Blocked subnets",
  geoblock: "Geoblocking",
  malicious: "Malicious networks",
  anti_amp: "Anti-amplification",
  tls_anomaly: "TLS anomalies",
  quic_anomaly: "QUIC anomalies",
  synflood: "SYN floods",
  icmp: "ICMP floods",
  fragment: "Fragment attacks",
  l4_anomaly: "Protocol anomalies",
  byte_rate: "Bandwidth limit",
  asn: "Networks by AS",
  synproxy: "SYN proxy: budget and bad cookies",
};

export const dropName = (slot) => DROP_NAMES[slot] ?? slot;

export const PRESET_SWITCHES = {
  geoip: ["preset_geoblock", "Geoblocking"],
  malicious: ["preset_malicious", "Malicious networks"],
  asn: ["preset_asn", "Networks by AS"],
};
