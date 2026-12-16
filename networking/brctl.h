#ifndef __BUSYBOX_BRCTL_H_
#define __BUSYBOX_BRCTL_H_

#define CONFIG_USE_BUFFALO_SNOOP
#define CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED

#include <sys/types.h>


#define ETH_ALEN (6)
#define BRCTL_ETH_ALEN (6)
/* the maximum number of source address mcsnoop can accept */
#define MCSNOOP_SRCENTRY_NUM (16)
#define MCSNOOP_UCENTRY_DEFSIZE (32)
#define MCSNOOP_UCENTRY_MAXSIZE (64)
#define MCSNOOP_AGEING_DEFSIZE (300 * HZ)      /* unit of HZ. */ 
#define MCSNOOP_AGEING_MAXSIZE (1000000 * HZ)  /* unit of HZ. */ 
#define MCSNOOP_DELAY_BLOCK_TIME (20 * HZ)     /* unit of HZ. */ 

#define MCSNOOP_PORTID_NUM (6)
#define MCSNOOP_TRANS_UC_NUM (3)
#define FBD_ENTRY_PORT_NAME_SIZE 14

enum mcsnoop_filtmode{
        MCSNOOP_MODE_INCLUDE,
        MCSNOOP_MODE_EXCLUDE
};

struct fdb_entry
{
	u_int8_t mac_addr[6];
// { add BUFFALO 070914 for mcsnoop
#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT && (defined CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED) // Modifyed by shatakeyama @ NTT-DATA-ITEC (2008/04/02)
	char port_name[FBD_ENTRY_PORT_NAME_SIZE];
#endif
#if (defined CONFIG_USE_BUFFALO_SNOOP) && (defined CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED)
	u_int16_t vid;
#endif
// } add BUFFALO 070914 for mcsnoop
	u_int8_t port_no;
	u_int8_t is_local;
	struct timeval ageing_timer_value;
};

//	{ Appended by shatakeyama @ NTT-DATA-ITEC (2007/06/21)
// Don't use cross compiler if_bridge.h
struct __fdb_entry__
{
	u_int8_t mac_addr[6];
// { add BUFFALO 070914 for mcsnoop
#if ENABLE_FEATURE_BRCTL_BUFFALO_SNOOP_SUPPORT && (defined CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED) // Modifyed by shatakeyama @ NTT-DATA-ITEC (2008/04/02)
	char port_name[FBD_ENTRY_PORT_NAME_SIZE];
#endif
#if (defined CONFIG_USE_BUFFALO_SNOOP) && (defined CONFIG_BUFFALO_LINUX_IF_BRIDGE_ENHANCED)
	u_int16_t vid;
#endif
// } add BUFFALO 070914 for mcsnoop
	u_int8_t port_no;
	u_int8_t is_local;
	u_int32_t ageing_timer_value;
	u_int32_t unused;
};
//	} Appended by shatakeyama @ NTT-DATA-ITEC (2007/06/21)

typedef struct mcsnoop_addrentry{
u_int32_t proto;
        u_int32_t addr_hash;
        u_int8_t addr[16];
}__attribute__ ((packed)) mcsnoop_addrentry_t;

typedef struct mcsnoop_ucentry{
	u_int8_t ucaddr[ETH_ALEN];
	/* Manage with highly layer address */
	u_int32_t uc_proto;
	u_int8_t uc_inaddr[14];

//	time_t uc_age;
	unsigned long uc_age;
	u_int32_t is_static; // obsolated
	u_int32_t wlan_sta_flag;

	void *port; /* pointer to netdevice */

	u_int8_t src_mode;
	u_int8_t src_entry_num;
	mcsnoop_addrentry_t src_entry[MCSNOOP_SRCENTRY_NUM];

// { modified for repeater
	u_int8_t have_targetaddr;
	u_int8_t tgaddr[ETH_ALEN];
// } modified for repeater
} mcsnoop_ucentry_t;

#endif
