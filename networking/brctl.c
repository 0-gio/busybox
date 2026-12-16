/* vi: set sw=4 ts=4: */
/*
 * Small implementation of brctl for busybox.
 *
 * Copyright (C) 2008 by Bernhard Reutner-Fischer
 *
 * Some helper functions from bridge-utils are
 * Copyright (C) 2000 Lennert Buytenhek
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
/* This applet currently uses only the ioctl interface and no sysfs at all.
 * At the time of this writing this was considered a feature.
 */
#include "libbb.h"
#include <linux/sockios.h>
#include <net/if.h>

#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT
#include "brctl.h"

#define BRCTL_ADD_RULE_IF 19
#define BRCTL_IOCTL_BUFFALO_OFFSET 21

#define BRCTL_RULE_FORWARD_ALL		(0)
#define BRCTL_RULE_FORWARD_MASK		(0x0000000F)
#define BRCTL_RULE_FORWARD_PPPOE	(1<<0)
#define BRCTL_RULE_FORWARD_IPV6		(1<<1)

#define BRCTL_SET_IP_MCAST          (BRCTL_IOCTL_BUFFALO_OFFSET + 0)
#define BRCTL_SET_IP_MCAST_POLICY   (BRCTL_IOCTL_BUFFALO_OFFSET + 1)
#define BRCTL_SET_IP_MCAST_FR_LOSS  (BRCTL_IOCTL_BUFFALO_OFFSET + 2)
#define BRCTL_SET_IP_MCAST_GRP_SIZE (BRCTL_IOCTL_BUFFALO_OFFSET + 3)
#define BRCTL_SET_IP_MCAST_ADDR     (BRCTL_IOCTL_BUFFALO_OFFSET + 4)
#define BRCTL_GET_IP_MCAST          (BRCTL_IOCTL_BUFFALO_OFFSET + 5)
#define BRCTL_GET_IP_MCAST_POLICY   (BRCTL_IOCTL_BUFFALO_OFFSET + 6)
#define BRCTL_GET_IP_MCAST_FR_LOSS  (BRCTL_IOCTL_BUFFALO_OFFSET + 7)
#define BRCTL_GET_IP_MCAST_GRP_SIZE (BRCTL_IOCTL_BUFFALO_OFFSET + 8)
#define BRCTL_GET_IP_MCAST_ADDR     (BRCTL_IOCTL_BUFFALO_OFFSET + 9)

#define BRCTL_GET_IP_MCAST_ENTRIES  (BRCTL_IOCTL_BUFFALO_OFFSET + 10)
#define BRCTL_SET_IP_MCAST_AGING    (BRCTL_IOCTL_BUFFALO_OFFSET + 11)

#define BRCTL_SET_IP_MCAST_IFRULE (BRCTL_IOCTL_BUFFALO_OFFSET + 12)
#define BRCTL_GET_IP_MCAST_IFRULE (BRCTL_IOCTL_BUFFALO_OFFSET + 13)
#define BRCTL_SET_IP_MCAST_FLUSH    (BRCTL_IOCTL_BUFFALO_OFFSET + 14)

#define BRCTL_SET_PORT_SEPARATE (BRCTL_IOCTL_BUFFALO_OFFSET + 15)
#define BRCTL_GET_PORT_SEPARATE (BRCTL_IOCTL_BUFFALO_OFFSET + 16)

#define BRCTL_SET_MODIFIED_PRIO (BRCTL_IOCTL_BUFFALO_OFFSET + 17)

#define MCSNOOP_MODE_PROTO_IGMP (0x1)
#define MCSNOOP_MODE_PROTO_MLD  (0x2)
#define MCSNOOP_MODE_PROTO_ALL  (0x3)

#endif

#ifndef SIOCBRADDBR
# define SIOCBRADDBR BRCTL_ADD_BRIDGE
#endif
#ifndef SIOCBRDELBR
# define SIOCBRDELBR BRCTL_DEL_BRIDGE
#endif
#ifndef SIOCBRADDIF
# define SIOCBRADDIF BRCTL_ADD_IF
#endif
#ifndef SIOCBRDELIF
# define SIOCBRDELIF BRCTL_DEL_IF
#endif


/* Maximum number of ports supported per bridge interface.  */
#ifndef MAX_PORTS
# define MAX_PORTS 1024
#endif

/* Use internal number parsing and not the "exact" conversion.  */
/* #define BRCTL_USE_INTERNAL 0 */ /* use exact conversion */
#define BRCTL_USE_INTERNAL 1

#if ENABLE_FEATURE_BRCTL_FANCY
# include <linux/if_bridge.h>

/* FIXME: These 4 funcs are not really clean and could be improved */
static ALWAYS_INLINE void strtotimeval(struct timeval *tv,
		const char *time_str)
{
	double secs;
# if BRCTL_USE_INTERNAL
	char *endptr;
	secs = /*bb_*/strtod(time_str, &endptr);
	if (endptr == time_str)
# else
	if (sscanf(time_str, "%lf", &secs) != 1)
# endif
		bb_error_msg_and_die(bb_msg_invalid_arg, time_str, "timespec");
	tv->tv_sec = secs;
	tv->tv_usec = 1000000 * (secs - tv->tv_sec);
}

static ALWAYS_INLINE unsigned long tv_to_jiffies(const struct timeval *tv)
{
	unsigned long long jif;

	jif = 1000000ULL * tv->tv_sec + tv->tv_usec;

	return jif/10000;
}
# if 0
static void jiffies_to_tv(struct timeval *tv, unsigned long jiffies)
{
	unsigned long long tvusec;

	tvusec = 10000ULL*jiffies;
	tv->tv_sec = tvusec/1000000;
	tv->tv_usec = tvusec - 1000000 * tv->tv_sec;
}
# endif
static unsigned long str_to_jiffies(const char *time_str)
{
	struct timeval tv;
	strtotimeval(&tv, time_str);
	return tv_to_jiffies(&tv);
}

static void arm_ioctl(unsigned long *args,
		unsigned long arg0, unsigned long arg1, unsigned long arg2)
{
	args[0] = arg0;
	args[1] = arg1;
	args[2] = arg2;
	args[3] = 0;
}
#endif

#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT
#define HZ 250

unsigned long __tv_to_jiffies(struct timeval *tv)
{
        unsigned long long jif;

        jif = 1000000ULL * tv->tv_sec + tv->tv_usec;
        return (HZ*jif)/1000000;
}

void __jiffies_to_tv(struct timeval *tv, unsigned long jiffies)
{
		unsigned long long tvusec;

		tvusec = (1000000ULL*jiffies)/HZ;
		tv->tv_sec = tvusec/1000000;
		tv->tv_usec = tvusec - 1000000 * tv->tv_sec;
}

void __copy_fdb(struct fdb_entry *ent, struct __fdb_entry__ *f)
{
		memcpy(ent->mac_addr, f->mac_addr, 6);
#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT && (defined CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED)
		memcpy(ent->port_name, f->port_name, IFNAMSIZ); // Appended by shatakeyama @ NTT-DATA-ITEC (2007/06/21)
#endif
		ent->port_no = f->port_no;
		ent->is_local = f->is_local;
		__jiffies_to_tv(&ent->ageing_timer_value, f->ageing_timer_value);
}
#endif

#ifdef CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED
#define MAX_PORTSEP_MACADDR 5
#include <linux/if_ether.h>
struct ifPortSepMacAddr {
	int              iListNum;
	unsigned char    MacAddr[MAX_PORTSEP_MACADDR][ETH_ALEN];
};

#define BRCTL_SET_PORT_SEPARATE_ARP       (BRCTL_IOCTL_BUFFALO_OFFSET + 18)
#define BRCTL_SET_PORT_SEPARATE_DHCP      (BRCTL_IOCTL_BUFFALO_OFFSET + 19)
#define BRCTL_SET_PORT_SEPARATE_MAC       (BRCTL_IOCTL_BUFFALO_OFFSET + 20)
#define BRCTL_ADD_PORT_SEPARATE_MACADDR   (BRCTL_IOCTL_BUFFALO_OFFSET + 21)
#define BRCTL_DEL_PORT_SEPARATE_MACADDR   (BRCTL_IOCTL_BUFFALO_OFFSET + 22)
#define BRCTL_GET_PORT_SEPARATE_EXTENTION (BRCTL_IOCTL_BUFFALO_OFFSET + 23)
#define BRCTL_FLUSH_PORT_SEPARATE_MACADDR (BRCTL_IOCTL_BUFFALO_OFFSET + 24)
#define BRCTL_SET_PORT_SEPARATE_PPPOE     (BRCTL_IOCTL_BUFFALO_OFFSET + 25)
#define BRCTL_SET_PORT_SEPARATE_IPV6      (BRCTL_IOCTL_BUFFALO_OFFSET + 26)

#define BRCTL_PORTSEP_MAC   (1<<0)
#define BRCTL_PORTSEP_ARP   (1<<1)
#define BRCTL_PORTSEP_DHCP  (1<<2)
#define BRCTL_PORTSEP_PPPOE (1<<3)
#define BRCTL_PORTSEP_IPV6  (1<<4)

static char *ML_ToTextMacaddr(
const unsigned char *n,
char *a_pBuf)
{
	char *c = a_pBuf;
	int i;

	for (i = 0; i < ETH_ALEN; i++) {
		if (i) {
			*c++ = ':';
		}
		c += sprintf(c, "%02X", n[i] & 0xff);
	}
	return a_pBuf;
}

extern void ML_ToMacAddr(
unsigned char * a_pMacAddr,
const char * a_pMacAddrText)
{
	int a[6], i;
	for(i = 0; i < 6; ++i){
		a[i] = 0;
	}
	sscanf(a_pMacAddrText, "%02x:%02x:%02x:%02x:%02x:%02x",
		a, a + 1, a + 2, a + 3, a + 4, a + 5);
	for(i = 0; i < 6; ++i){
		a_pMacAddr[i] = (unsigned char)a[i];
	}
}
#endif

int brctl_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int brctl_main(int argc UNUSED_PARAM, char **argv)
{
	static const char keywords[] ALIGN1 =
		"addbr\0" "delbr\0" "addif\0" "delif\0"
	IF_FEATURE_BRCTL_FANCY(
		"stp\0"
		"setageing\0" "setfd\0" "sethello\0" "setmaxage\0"
		"setpathcost\0" "setportprio\0" "setbridgeprio\0"
	)
	IF_FEATURE_BRCTL_SHOW("show\0")
	IF_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT(
		"addrif\0" "setruleif\0" "getipmcast\0" "setipmcast\0"
		"getipmcastpolicy\0" "setipmcastpolicy\0"
		"getipmcastfrloss\0" "setipmcastfrloss\0"
		"getipmcastgrpsize\0" "setipmcastgrpsize\0"
		"setipmcastageing\0" "setipmcastflush\0" "setgcint\0"
		"showmmacs\0" )
#ifdef	CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED
		"setportsep\0" "getportsep\0" "setportseparp\0" "setportsepdhcp\0"
		"setportseppppoe\0" "setportsepipv6\0" "setportsepmac\0"
		"addportsepmac\0" "delportsepmac\0" "flushportsepmac\0"
#endif
	;
	enum { ARG_addbr = 0, ARG_delbr, ARG_addif, ARG_delif
		IF_FEATURE_BRCTL_FANCY(,
		   ARG_stp,
		   ARG_setageing, ARG_setfd, ARG_sethello, ARG_setmaxage,
		   ARG_setpathcost, ARG_setportprio, ARG_setbridgeprio
		)
		IF_FEATURE_BRCTL_SHOW(, ARG_show)
		IF_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT(,
			ARG_addrif, ARG_setruleif, ARG_getipmcast, ARG_setipmcast,
			ARG_getipmcastpolicy, ARG_setipmcastpolicy,  
			ARG_getipmcastfrloss, ARG_setipmcastfrloss,
			ARG_getipmcastgrpsize, ARG_setipmcastgrpsize,
			ARG_setipmcastageing, ARG_setipmcastflush, ARG_setgcint,
			ARG_showmmacs
		)
#ifdef CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED
		,ARG_setportsep, ARG_getportsep, ARG_setportseparp, ARG_setportsepdhcp,
		ARG_setportseppppoe, ARG_setportsepipv6, ARG_setportsepmac,
		ARG_addportsepmac, ARG_delportsepmac, ARG_flushportsepmac
#endif
	};

	int fd;
	smallint key;
	struct ifreq ifr;
	char *br, *brif;

	argv++;
	while (*argv) {
#if ENABLE_FEATURE_BRCTL_FANCY
		int ifidx[MAX_PORTS];
		unsigned long args[4];
		ifr.ifr_data = (char *) &args;
#endif

		key = index_in_strings(keywords, *argv);
		if (key == -1) /* no match found in keywords array, bail out. */
			bb_error_msg_and_die(bb_msg_invalid_arg, *argv, applet_name);
		argv++;
		fd = xsocket(AF_INET, SOCK_STREAM, 0);

#if ENABLE_FEATURE_BRCTL_SHOW
		if (key == ARG_show) { /* show */
			char brname[IFNAMSIZ];
			int bridx[MAX_PORTS];
			int i, num;
			arm_ioctl(args, BRCTL_GET_BRIDGES,
						(unsigned long) bridx, MAX_PORTS);
			num = xioctl(fd, SIOCGIFBR, args);
			printf("bridge name\tbridge id\t\tSTP enabled\tinterfaces\n");
			for (i = 0; i < num; i++) {
				char ifname[IFNAMSIZ];
				int j, tabs;
				struct __bridge_info bi;
				unsigned char *x;

				if (!if_indextoname(bridx[i], brname))
					bb_perror_msg_and_die("can't get bridge name for index %d", i);
				strncpy_IFNAMSIZ(ifr.ifr_name, brname);

				arm_ioctl(args, BRCTL_GET_BRIDGE_INFO,
							(unsigned long) &bi, 0);
				xioctl(fd, SIOCDEVPRIVATE, &ifr);
				printf("%s\t\t", brname);

				/* print bridge id */
				x = (unsigned char *) &bi.bridge_id;
				for (j = 0; j < 8; j++) {
					printf("%.2x", x[j]);
					if (j == 1)
						bb_putchar('.');
				}
				printf(bi.stp_enabled ? "\tyes" : "\tno");

				/* print interface list */
				memset(ifidx, 0, sizeof ifidx);
				arm_ioctl(args, BRCTL_GET_PORT_LIST,
							(unsigned long) ifidx, MAX_PORTS);
				xioctl(fd, SIOCDEVPRIVATE, &ifr);
				tabs = 0;
				for (j = 0; j < MAX_PORTS; j++) {
					if (!ifidx[j])
						continue;
					if (!if_indextoname(ifidx[j], ifname))
						bb_perror_msg_and_die("can't get interface name for index %d", j);
					if (tabs)
						printf("\t\t\t\t\t");
					else
						tabs = 1;
					printf("\t\t%s\n", ifname);
				}
				if (!tabs)  /* bridge has no interfaces */
					bb_putchar('\n');
			}
			goto done;
		}
#endif

		if (!*argv) /* all but 'show' need at least one argument */
			bb_show_usage();

		br = *argv++;

		if (key == ARG_addbr || key == ARG_delbr) { /* addbr or delbr */
			int ret;
			ret = ioctl(fd,
				key == ARG_addbr ? SIOCBRADDBR : SIOCBRDELBR,
				br);
			if (ret < 0) {
				arm_ioctl(args,
					key == ARG_addbr ? BRCTL_ADD_BRIDGE : BRCTL_DEL_BRIDGE,
					(unsigned long) br, 0); 
				ret = ioctl(fd, SIOCSIFBR, args);
			}
			if (ret < 0) {
				bb_perror_msg_and_die("bridge %s", br);
			}
			goto done;
		}

#if !ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT
		if (!*argv) /* all but 'addbr/delbr' need at least two arguments */
			bb_show_usage();
#endif

		strncpy_IFNAMSIZ(ifr.ifr_name, br);
		if (key == ARG_addif || key == ARG_delif) { /* addif or delif */
			int ret;
			int if_index;
			brif = *argv;
			if_index = if_nametoindex(brif);
			if (!if_index) {
				bb_perror_msg_and_die("iface %s", brif);
			}
			ifr.ifr_ifindex = if_index;
#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT 
			if (key == ARG_addif)
			{
				argv++;
				if (*argv)
					args[2] = strtoul(*argv, NULL, 10);
				args[0] = BRCTL_ADD_IF;
				args[1] = if_index;
				ifr.ifr_data = (char *) &args;
				ret = ioctl(fd, SIOCDEVPRIVATE, &ifr);
			}
			else
#endif
			ret = ioctl(fd,
					key == ARG_addif ? SIOCBRADDIF : SIOCBRDELIF,
					&ifr);
			if (ret < 0) {
				arm_ioctl(args,
					key == ARG_addif ? BRCTL_ADD_IF : BRCTL_DEL_IF,
					if_index, 0); 
				ifr.ifr_data = (char *) &args;
				ret = ioctl(fd, SIOCDEVPRIVATE, &ifr);
			}
			if (ret < 0) {
				bb_perror_msg_and_die("bridge %s", br);
			}
			goto done_next_argv;
		}
#if ENABLE_FEATURE_BRCTL_FANCY
		if (key == ARG_stp) { /* stp */
			static const char no_yes[] ALIGN1 =
				"0\0" "off\0" "n\0" "no\0"   /* 0 .. 3 */
				"1\0" "on\0"  "y\0" "yes\0"; /* 4 .. 7 */
			int onoff = index_in_strings(no_yes, *argv);
			if (onoff < 0)
				bb_error_msg_and_die(bb_msg_invalid_arg, *argv, applet_name);
			onoff = (unsigned)onoff / 4;
			arm_ioctl(args, BRCTL_SET_BRIDGE_STP_STATE, onoff, 0);
			goto fire;
		}
		if ((unsigned)(key - ARG_setageing) < 4) { /* time related ops */
			static const uint8_t ops[] ALIGN1 = {
				BRCTL_SET_AGEING_TIME,          /* ARG_setageing */
				BRCTL_SET_BRIDGE_FORWARD_DELAY, /* ARG_setfd     */
				BRCTL_SET_BRIDGE_HELLO_TIME,    /* ARG_sethello  */
				BRCTL_SET_BRIDGE_MAX_AGE        /* ARG_setmaxage */
			};
			arm_ioctl(args, ops[key - ARG_setageing], str_to_jiffies(*argv), 0);
			goto fire;
		}
		if (key == ARG_setpathcost
		 || key == ARG_setportprio
		 || key == ARG_setbridgeprio
		) {
			static const uint8_t ops[] ALIGN1 = {
				BRCTL_SET_PATH_COST,      /* ARG_setpathcost   */
				BRCTL_SET_PORT_PRIORITY,  /* ARG_setportprio   */
				BRCTL_SET_BRIDGE_PRIORITY /* ARG_setbridgeprio */
			};
			int port = -1;
			unsigned arg1, arg2;

			if (key != ARG_setbridgeprio) {
				/* get portnum */
				unsigned i;

				port = if_nametoindex(*argv++);
				if (!port)
					bb_error_msg_and_die(bb_msg_invalid_arg, *argv, "port");
				memset(ifidx, 0, sizeof ifidx);
				arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
						  MAX_PORTS);
				xioctl(fd, SIOCDEVPRIVATE, &ifr);
				for (i = 0; i < MAX_PORTS; i++) {
					if (ifidx[i] == port) {
						port = i;
						break;
					}
				}
			}
			arg1 = port;
			arg2 = xatoi_positive(*argv);
			if (key == ARG_setbridgeprio) {
				arg1 = arg2;
				arg2 = 0;
			}
			arm_ioctl(args, ops[key - ARG_setpathcost], arg1, arg2);
		}
#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT
		if (key == ARG_addrif)
		{
			brif = *argv++;
			ifr.ifr_ifindex = if_nametoindex(brif);
			if (!ifr.ifr_ifindex) {
				bb_perror_msg_and_die("iface %s", brif);
			}
			int rulenum = atoi(argv);	
			if (rulenum < 0 || rulenum > 0xffff) {
				printf( "rule index is out of range %d!(0-254)\n", rulenum);
				printf(stderr, "0x001 = FORWARD_PPPOE\n");
				printf(stderr, "0x002 = FORWARD_IPV6\n");
				printf(stderr, "0x100 = Snooping feature: Translation to Unicast\n");
				printf(stderr, "0x200 = Snooping feature: Works as Router Port\n");
				goto done_next_argv;
			}
			args[0] = BRCTL_ADD_RULE_IF;
			args[1] = ifr.ifr_ifindex;
			args[2] = rulenum;
			ioctl(fd, SIOCDEVPRIVATE, &ifr);
			goto done_next_argv;
		}
		if (key == ARG_setruleif)
		{
			brif = *argv++;
			ifr.ifr_ifindex = if_nametoindex(brif);
			if (!ifr.ifr_ifindex) {
				bb_perror_msg_and_die("iface %s", brif);
			}
			args[0] = BRCTL_SET_IP_MCAST_IFRULE;
			args[1] = ifr.ifr_ifindex;
			args[2] = strtoul(argv, NULL, 10);;
			ioctl(fd, SIOCDEVPRIVATE, &ifr);
			goto done_next_argv;
		}
		if (key == ARG_getipmcast)
		{
			unsigned long val;
			args[0] = BRCTL_GET_IP_MCAST;
			args[1] = (unsigned long)&val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to get ip mcast flag\n");
			else
				printf("ip mcast:%s\n", (val?"enabled":"disabled"));
			goto done;
		}
		if (key == ARG_setipmcast)
		{
			unsigned long val;
			sscanf(*argv, "%ld", &val);
			args[0] = BRCTL_SET_IP_MCAST;
			args[1] = val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set ip mcast flag\n");
			goto done_next_argv;
		}
		if (key == ARG_getipmcastpolicy)
		{
			char *policy = NULL;
			unsigned long val;
			args[0] = BRCTL_GET_IP_MCAST_POLICY;
			args[1] = (unsigned long)&val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to get ip mcast policy\n");
			else
			{
				switch(val){
					case MCSNOOP_MODE_PROTO_IGMP:
						policy = "SNOOP IGMP";
						break;
					case MCSNOOP_MODE_PROTO_MLD:
						policy = "SNOOP MLD";
						break;
					case (MCSNOOP_MODE_PROTO_IGMP | MCSNOOP_MODE_PROTO_MLD):
						policy = "SNOOP both IGMP and MLD";
						break;
					default:
						policy = "NONE";
						break;
				}
				printf("ip mcast policy: %s\n", policy);
			}
			goto done;
		}
		if (key == ARG_setipmcastpolicy)
		{
			unsigned long val;
			sscanf(*argv, "%ld", &val);
			args[0] = BRCTL_SET_IP_MCAST_POLICY;
			args[1] = val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set ip mcast policy\n");
			goto done_next_argv;
		}
		if (key == ARG_getipmcastfrloss)
		{
			unsigned long val;
			args[0] = BRCTL_GET_IP_MCAST_FR_LOSS;
			args[1] = (unsigned long)&val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to get ip mcast frloss\n");
			else
				printf("ip mcast frame loss:%ld\n", val);
			goto done;
		}
		if (key == ARG_setipmcastfrloss)
		{
			unsigned long val;
			sscanf(*argv, "%ld", &val);
			args[0] = BRCTL_SET_IP_MCAST_FR_LOSS;
			args[1] = val;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set ip mcast frame loss\n");
			goto done_next_argv;
		}
		if (key == ARG_getipmcastgrpsize)
		{
			unsigned long val;
			args[0] = BRCTL_GET_IP_MCAST_GRP_SIZE;
			args[1] = (unsigned long)&val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to get ip mcast grp size\n");
			else
				printf("ip mcast grp size:%ld\n", val);
			goto done;
		}
		if (key == ARG_setipmcastgrpsize)
		{
			unsigned long val;
			sscanf(*argv, "%ld", &val);
			args[0] = BRCTL_SET_IP_MCAST_GRP_SIZE;
			args[1] = val;;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set ip mcast grp size\n");
			goto done_next_argv;
		}
		if (key == ARG_setipmcastageing || key == ARG_setgcint)
		{
			unsigned long jif;
			double secs;
			struct timeval tv;

			sscanf(*argv, "%lf", &secs);
			tv.tv_sec = secs;
			tv.tv_usec = 1000000 * (secs - tv.tv_sec);
			jif = __tv_to_jiffies(&tv);

			args[0] = (key == ARG_setipmcastageing ? BRCTL_SET_IP_MCAST_AGING : BRCTL_SET_GC_INTERVAL);
			args[1] = jif;
			ioctl(fd, SIOCDEVPRIVATE, &ifr);
			goto done_next_argv;
		}
		if (key == ARG_setipmcastflush)
		{
			args[0] = BRCTL_SET_IP_MCAST_FLUSH;
			ioctl(fd, SIOCDEVPRIVATE, &ifr);
			goto done_next_argv;
		}
		if (key == ARG_showmmacs)
		{
			struct fdb_entry *mclist;
			int i;
			unsigned long num, offset;

			num = 128;
			offset = 0;

			mclist = (struct fdb_entry *)malloc(sizeof(struct fdb_entry) * num);
			if(!mclist){
				printf("ERROR: malloc failed. break process.\n");
				goto done;
			}

			printf("EntryID\tMulticastMac\tVID\t\tAge\tPort\n");
			
			while(1){
				//if((br_read_mclist(br, mclist, offset, &num)) != 0)
				//	break;
				struct __fdb_entry__ *f;
				//int i;

				f = (struct __fdb_entry__ *)malloc(sizeof(struct __fdb_entry__) * num);
				if(!f) 
					goto done;
				args[0] = BRCTL_GET_IP_MCAST_ENTRIES;
				args[1] = (unsigned long)f;
				args[2] = (unsigned long)&num;
				args[3] = (unsigned long)offset;
				ifr.ifr_data = (char *) &args;
				if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				{
					free(f);
					goto done;
				}
				for (i=0; i < (num); i++)
					__copy_fdb(mclist+i, f+i);
				free(f);

				for(i=0; i<num; i++){
					mcsnoop_ucentry_t src_entry[MCSNOOP_SRCENTRY_NUM];
					unsigned long src_entry_num = MCSNOOP_SRCENTRY_NUM;
					int j;
					char devname[IFNAMSIZ];
					char inet_buff[INET_ADDRSTRLEN > INET6_ADDRSTRLEN ? INET_ADDRSTRLEN : INET6_ADDRSTRLEN] = {0x0};

					printf("%03u %02x:%02x:%02x:%02x:%02x:%02x %04u %lu %08x\n",
				   			i, mclist[i].mac_addr[0], mclist[i].mac_addr[1], mclist[i].mac_addr[2],
				   			mclist[i].mac_addr[3], mclist[i].mac_addr[4], mclist[i].mac_addr[5],
				   			mclist[i].vid, mclist[i].ageing_timer_value.tv_sec, mclist[i].port_no);

					memcpy(src_entry, &mclist[i], sizeof(struct fdb_entry));

					u_int8_t mcaddr[ETH_ALEN];
					u_int16_t vid;
					struct fdb_entry *fdbs = (struct fdb_entry *)src_entry;
					struct __fdb_entry__ *kern_fdbs = (struct __fdb_entry__ *)fdbs;
					memcpy(mcaddr, fdbs->mac_addr, ETH_ALEN);
					vid = fdbs->vid;

					memset(fdbs, 0x0, sizeof(struct __fdb_entry__));
					memcpy(kern_fdbs->mac_addr, mcaddr, ETH_ALEN);
					kern_fdbs->vid = vid;
					args[0] = BRCTL_GET_IP_MCAST_ADDR;
					args[1] = (unsigned long)fdbs;
					args[2] = (unsigned long)&src_entry_num;
					ifr.ifr_data = (char *) &args;
					if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
					{
						printf(" <- unable to get mcast addr on db\n");
					}

					if(src_entry_num <= 0 || src_entry_num > MCSNOOP_SRCENTRY_NUM){
						printf(" <- entry range out of range, %lu\n", src_entry_num);
					}

					for(j=0; j<src_entry_num; j++){
#if (defined PLATFORM_bcm)
// uc_inaddr & uc_inaddr
// Only Broadcom [buffalo_mcsnoop.h] member
						inet_ntop(src_entry[j].uc_proto == AF_INET ? AF_INET : AF_INET6,
						  	src_entry[j].uc_inaddr, inet_buff, sizeof(inet_buff));
#endif
						printf(" <- [%02u] %02x:%02x:%02x:%02x:%02x:%02x(%s) age %04lu port %s mode %s num_srcs %u ascap %08x\n",
							j,
							src_entry[j].ucaddr[0], src_entry[j].ucaddr[1], src_entry[j].ucaddr[2],
							src_entry[j].ucaddr[3],src_entry[j].ucaddr[4],src_entry[j].ucaddr[5],
							inet_buff,
							src_entry[j].uc_age, if_indextoname((unsigned int)src_entry[j].port, devname),
							src_entry[j].src_mode == MCSNOOP_MODE_INCLUDE ? "IN" : "EX", src_entry[j].src_entry_num,
							src_entry[j].wlan_sta_flag);
					}
				}

				offset += num;
				break;
			}
			goto done;
		}
#endif

#ifdef	CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED
		if (key == ARG_setportsep)
		{	
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv++);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_SET_PORT_SEPARATE;
			args[1] = port;

			if(strcmp(*argv, "on") == 0)
				args[2] = 1;
			else if(strcmp(*argv, "off") == 0)
				args[2] = 0;
			else
				bb_perror_msg_and_die("invalid protsep state %s\n", *argv); 
		
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set port sep\n");
			goto done;
		}
		if (key == ARG_getportsep)
		{
			int port = -1;
			/* get portnum */
			unsigned i;
			int separete_state;
			brif = *argv++;
			port = if_nametoindex(brif);
			if (!port)
				bb_error_msg_and_die(bb_msg_invalid_arg, *argv, "port");
			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_GET_PORT_SEPARATE;
			args[1] = &separete_state;
			args[2] = port;

			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				bb_perror_msg_and_die("unable to get portsep\n");
			if(separete_state == 1){
				printf("%s\tportseparate = %s\n", brif, "on");
			} else {
				printf("%s\tportseparate = %s\n", brif, "off");
			}


			unsigned long extention    = 0;
			struct ifPortSepMacAddr IfMacaddr;
			memset( &IfMacaddr, 0, sizeof(struct ifPortSepMacAddr));
			args[0] = BRCTL_GET_PORT_SEPARATE_EXTENTION;
			args[1] = &extention;
			args[2] = port;
			args[3] = &IfMacaddr;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				bb_perror_msg_and_die("unable to get portsepextention\n");
			if( extention & BRCTL_PORTSEP_ARP ){
				printf("%s\t\t through Arp Packet = %s\n", brif, "on");
			}else{
				printf("%s\t\t through Arp Packet = %s\n", brif, "off");
			}
			if( extention & BRCTL_PORTSEP_DHCP ){
				printf("%s\t\t through DHCP Packet = %s\n", brif, "on");
			}else{
				printf("%s\t\t through DHCP Packet = %s\n", brif, "off");
			}
			if( extention & BRCTL_PORTSEP_PPPOE ){
				printf("%s\t\t through PPPOE Packet = %s\n", brif, "on");
			}else{
				printf("%s\t\t through PPPOE Packet = %s\n", brif, "off");
			}
			if( extention & BRCTL_PORTSEP_IPV6 ){
				printf("%s\t\t through IPV6 Packet = %s\n", brif, "on");
			}else{
				printf("%s\t\t through IPV6 Packet = %s\n", brif, "off");
			}
			if( extention & BRCTL_PORTSEP_MAC ){
				printf("%s\t\t through Preset MAC Packet = %s\n", brif, "on");
			}else{
				printf("%s\t\t through Preset MAC Packet = %s\n", brif, "off");
			}
			
			int iCnt = 0;
	//		int jCnt = 0;
			char stringMacAddr[24];
			while( iCnt < IfMacaddr.iListNum ){
				unsigned char * ptMacaddr = IfMacaddr.MacAddr[iCnt];
				ML_ToTextMacaddr(ptMacaddr, stringMacAddr);
				printf("%s\t\t\t %d   %s\n", brif, iCnt+1, stringMacAddr);
				if( iCnt > 5 ){
					// SafeCode
					printf("something wrong!!!!!\n");
					break;
				}
				iCnt++;
			}
			goto done;
		}
		if (key == ARG_addportsepmac)		//add by seal to support 140918 
		{
			int port = -1;
			/* get portnum */
			unsigned i;
			unsigned char MacAddr[ETH_ALEN];

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
			argv++;
			ML_ToMacAddr(MacAddr, *argv);
			args[0] = BRCTL_ADD_PORT_SEPARATE_MACADDR;
			args[1] = port;
			args[2] = MacAddr;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to add port sep mac\n");
			goto done;
		}
		if (key == ARG_setportseparp)
		{	
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_SET_PORT_SEPARATE_ARP;
			args[1] = port;

			argv++;
			if(strcmp(*argv, "on") == 0)
				args[2] = 1;
			else if(strcmp(*argv, "off") == 0)
				args[2] = 0;
			else
				bb_perror_msg_and_die("invalid protsep arp state %s\n", *argv); 
		
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set port sep arp\n");
			goto done;
		}
		if (key == ARG_setportsepdhcp)
		{	
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_SET_PORT_SEPARATE_DHCP;
			args[1] = port;

			argv++;
			if(strcmp(*argv, "on") == 0)
				args[2] = 1;
			else if(strcmp(*argv, "off") == 0)
				args[2] = 0;
			else
				bb_perror_msg_and_die("invalid protsep dhcp state %s\n", *argv); 
		
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set port sep dhcp\n");
			goto done;
		}
		if (key == ARG_setportseppppoe)
		{	
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_SET_PORT_SEPARATE_PPPOE;
			args[1] = port;

			argv++;
			if(strcmp(*argv, "on") == 0)
				args[2] = 1;
			else if(strcmp(*argv, "off") == 0)
				args[2] = 0;
			else
				bb_perror_msg_and_die("invalid protsep pppoe state %s\n", *argv); 
		
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set port sep pppoe\n");
			goto done;
		}
		if (key == ARG_setportsepmac)
		{	
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_SET_PORT_SEPARATE_MAC;
			args[1] = port;

			argv++;
			if(strcmp(*argv, "on") == 0)
				args[2] = 1;
			else if(strcmp(*argv, "off") == 0)
				args[2] = 0;
			else
				bb_perror_msg_and_die("invalid protsep mac state %s\n", *argv); 
		
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to set port sep mac\n");
			goto done;
		}
		if (key == ARG_flushportsepmac)
		{
			int port = -1;
			/* get portnum */
			unsigned i;

			port = if_nametoindex(*argv);
			if (!port)
				bb_error_msg_and_die("invalid brif %s", *argv);

			memset(ifidx, 0, sizeof ifidx);
			arm_ioctl(args, BRCTL_GET_PORT_LIST, (unsigned long)ifidx,
					  MAX_PORTS);
			xioctl(fd, SIOCDEVPRIVATE, &ifr);
			for (i = 0; i < MAX_PORTS; i++) {
				if (ifidx[i] == port) {
					port = i;
					break;
				}
			}
	
			args[0] = BRCTL_FLUSH_PORT_SEPARATE_MACADDR;
			args[1] = port;
			if (ioctl(fd, SIOCDEVPRIVATE, &ifr) < 0)
				printf("unable to flush port sep mac\n");
			goto done;
		}
#endif

 fire:
		/* Execute the previously set command */
		xioctl(fd, SIOCDEVPRIVATE, &ifr);
#endif
 done_next_argv:
		argv++;
 done:
		close(fd);
	}

	return EXIT_SUCCESS;
}
