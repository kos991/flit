#include <assert.h>
#include <arpa/inet.h>
#include <string.h>
#include "../ebpf/core7_shared.h"

int main(void)
{
    assert(core7_tproxy_mark(0x80030001U) == 0x80030201U);
    assert(core7_tproxy_mark(0x200U) == 0x200U);
    assert(core7_remaining_ttl(0, 0) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 10000000001ULL) == 19);
    assert(core7_remaining_ttl(30000000000ULL, 29000000000ULL) == 1);
    assert(core7_remaining_ttl(30000000000ULL, 29000000001ULL) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 30000000000ULL) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 30000000001ULL) == 0);

    /* Only Proxy and Userspace may proceed to SYN admission. */
    assert(core7_lan_action(0, CORE7_OUT_DIRECT) == DEVICE_DIRECT);
    assert(core7_lan_action(0, -1) == DEVICE_USER);
    assert(core7_lan_action(DEVICE_PROXY, CORE7_OUT_DIRECT) == DEVICE_PROXY);
    assert(core7_lan_action(DEVICE_USER, CORE7_OUT_DIRECT) == DEVICE_USER);
    assert(core7_lan_action(DEVICE_BLOCK, CORE7_OUT_DIRECT) == DEVICE_BLOCK);
    assert(core7_lan_action(DEVICE_DIRECT, CORE7_OUT_PROXY_BASE) == DEVICE_DIRECT);

    static struct core7_arena_layout a;
    unsigned char mac[] = {1,2,3,4,5,6};
    unsigned int ip = inet_addr("192.168.1.8");
    unsigned int other = inet_addr("192.168.2.8");
    assert(device_action(&a, ip, mac) == 0);
    a.device_count = 2;
    a.devices[0].has_mac = 1;
    memcpy(a.devices[0].mac, mac, sizeof(mac));
    a.devices[0].action = DEVICE_PROXY;
    a.devices[0].network = inet_addr("192.168.1.0");
    a.devices[0].mask = inet_addr("255.255.255.0");
    a.devices[1] = a.devices[0];
    a.devices[1].has_mac = 0;
    a.devices[1].action = DEVICE_BLOCK;
    assert(device_action(&a, ip, mac) == DEVICE_PROXY);
    assert(device_action(&a, other, mac) == 0);
    mac[0] = 2;
    assert(device_action(&a, ip, mac) == DEVICE_BLOCK);
    a.devices[1].action = DEVICE_DIRECT;
    assert(device_action(&a, ip, mac) == DEVICE_DIRECT);
    a.policy_seq = 1;
    assert(device_action(&a, ip, mac) == DEVICE_USER);
    a.policy_seq = 2;
    a.hdr.userspace_policy = 1;
    assert(device_action(&a, other, mac) == DEVICE_USER);
}
