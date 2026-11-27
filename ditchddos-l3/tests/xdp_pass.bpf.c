/* For the client end of the veth pair in vm-guest.sh: veth delivers XDP_TX frames only to a peer
 * that runs XDP. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

SEC("xdp")
int xdp_pass(struct xdp_md *ctx __attribute__((unused)))
{
	return XDP_PASS;
}
