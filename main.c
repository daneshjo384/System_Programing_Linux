#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>

static struct nf_hook_ops nfin;

// ????? ?? ??? ?? ?????? ???? ???? ???? ???????? ??????
unsigned int hook_func_in(unsigned int hooknum,
                          struct sk_buff *skb,
                          const struct net_device *in,
                          const struct net_device *out,
                          int (*okfn)(struct sk_buff *))
{
    struct iphdr *iph;
    struct tcphdr *tcph;

    if (!skb)
        return NF_ACCEPT;

    iph = ip_hdr(skb);
    if (iph->protocol == IPPROTO_TCP) {
        tcph = tcp_hdr(skb);
        printk(KERN_INFO "Security Module: TCP Packet from %pI4 to %pI4, Port: %d -> %d\n",
               &iph->saddr, &iph->daddr, ntohs(tcph->source), ntohs(tcph->dest));

        // ????: ????? ???? ???? 80
        if (ntohs(tcph->dest) == 80) {
            printk(KERN_WARNING "Security Module: Blocking HTTP traffic on port 80\n");
            return NF_DROP; // ???? ?? ?????????
        }
    }

    return NF_ACCEPT; // ???? ?? ????? ???? ??????
}

static int __init init_main(void)
{
    nfin.hook     = hook_func_in;
    nfin.hooknum  = NF_INET_PRE_ROUTING; // ??? ?? ????????
    nfin.pf       = PF_INET; // ??? IPv4
    nfin.priority = NF_IP_PRI_FIRST;
    nf_register_hook(&nfin);

    printk(KERN_INFO "Security Module Loaded\n");
    return 0;
}

static void __exit cleanup_main(void)
{
    nf_unregister_hook(&nfin);
    printk(KERN_INFO "Security Module Removed\n");
}

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Simple Network Security Module");
MODULE_AUTHOR("Your Name");

module_init(init_main);
module_exit(cleanup_main);