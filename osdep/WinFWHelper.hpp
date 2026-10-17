/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#ifndef WIN_FW_HELPER_H_
#define WIN_FW_HELPER_H_

#include "../node/InetAddress.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ZeroTier {

/**
 * Manages per-IP ICMP allow rules in the Windows firewall
 *
 * All operations are queued and executed asynchronously on a dedicated
 * worker thread via the Windows Firewall COM API (INetFwPolicy2). Callers
 * (e.g. the service main loop) are therefore never blocked by firewall
 * operations, which previously spawned a PowerShell process per call and
 * waited for it to exit.
 */
class WinFWHelper {
  public:
	static void newICMPRule(const InetAddress& ip, uint64_t nwid);
	static void removeICMPRule(const InetAddress& ip, uint64_t nwid);
	static void removeICMPRules(uint64_t nwid);
	static void removeICMPRules();

	/**
	 * Wait until all queued firewall operations have been executed
	 *
	 * @param timeoutMs Maximum time to wait in milliseconds
	 * @return True if the queue was drained within the timeout
	 */
	static bool flush(unsigned int timeoutMs);
};

}	// namespace ZeroTier

#endif
