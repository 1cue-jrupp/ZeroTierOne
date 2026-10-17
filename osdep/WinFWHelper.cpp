/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "WinFWHelper.hpp"

#include <WinSock2.h>
#include <Windows.h>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <netfw.h>
#include <oleauto.h>
#include <thread>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace ZeroTier {

namespace {

// Rule names are kept identical to the ones previously created via PowerShell
// (zerotier-icmpv4-<nwid><ip/bits>) so that rules left over from older versions
// are still found and removed.
#define ZT_WINFW_RULE_PREFIX "zerotier-icmp"
#define ZT_WINFW_RULE_GROUP L"ZeroTier One"
#define ZT_WINFW_MAX_ATTEMPTS 5

enum OpType { OP_ADD, OP_REMOVE_EXACT, OP_REMOVE_PREFIX };

struct Op {
	OpType type;
	std::wstring name;		   // rule name, or name prefix for OP_REMOVE_PREFIX
	std::wstring localAddress; // OP_ADD only
	bool v6;				   // OP_ADD only
};

std::mutex s_lock;
std::condition_variable s_workCond;
std::condition_variable s_idleCond;
std::deque<Op> s_queue;
bool s_threadStarted = false;
bool s_busy = false;

std::wstring widen(const std::string& s)
{
	return std::wstring(s.begin(), s.end());   // names and addresses are plain ASCII
}

std::string nwidString(uint64_t nwid)
{
	char tmp[32];
	snprintf(tmp, sizeof(tmp), "%.16llx", (unsigned long long)nwid);
	return std::string(tmp);
}

std::wstring rulePrefix(bool v6, uint64_t nwid)
{
	return widen(std::string(ZT_WINFW_RULE_PREFIX) + (v6 ? "v6-" : "v4-") + nwidString(nwid));
}

std::wstring ruleName(const InetAddress& ip, uint64_t nwid)
{
	char ipbuf[64];
	return rulePrefix(ip.isV6(), nwid) + widen(ip.toString(ipbuf));
}

// Collect the names of all rules matching name exactly, or starting with name if prefix is true.
// A name appears once per matching rule, so duplicates are returned multiple times.
HRESULT findRules(INetFwRules* rules, const std::wstring& name, bool prefix, std::vector<std::wstring>& found)
{
	IUnknown* unk = nullptr;
	HRESULT hr = rules->get__NewEnum(&unk);
	if (FAILED(hr) || ! unk)
		return FAILED(hr) ? hr : E_FAIL;

	IEnumVARIANT* en = nullptr;
	hr = unk->QueryInterface(__uuidof(IEnumVARIANT), (void**)&en);
	unk->Release();
	if (FAILED(hr) || ! en)
		return FAILED(hr) ? hr : E_FAIL;

	VARIANT v;
	VariantInit(&v);
	ULONG fetched = 0;
	while ((en->Next(1, &v, &fetched) == S_OK) && (fetched == 1)) {
		if ((v.vt == VT_DISPATCH) && (v.pdispVal)) {
			INetFwRule* r = nullptr;
			if (SUCCEEDED(v.pdispVal->QueryInterface(__uuidof(INetFwRule), (void**)&r)) && r) {
				BSTR n = nullptr;
				if (SUCCEEDED(r->get_Name(&n)) && n) {
					const std::wstring rn(n, SysStringLen(n));
					if (prefix ? (rn.compare(0, name.length(), name) == 0) : (rn == name))
						found.push_back(rn);
					SysFreeString(n);
				}
				r->Release();
			}
		}
		VariantClear(&v);
	}
	en->Release();
	return S_OK;
}

HRESULT removeRules(INetFwRules* rules, const std::wstring& name, bool prefix)
{
	std::vector<std::wstring> found;
	HRESULT hr = findRules(rules, name, prefix, found);
	if (FAILED(hr))
		return hr;
	for (std::vector<std::wstring>::const_iterator n(found.begin()); n != found.end(); ++n) {
		BSTR b = SysAllocString(n->c_str());
		rules->Remove(b);	// may report an error if a previous call already removed all rules of this name
		SysFreeString(b);
	}
	return S_OK;
}

HRESULT addRule(INetFwRules* rules, const Op& op)
{
	// Remove any existing rules of the same name first so repeated adds (e.g. after
	// every service restart) do not pile up duplicate rules.
	HRESULT hr = removeRules(rules, op.name, false);
	if (FAILED(hr))
		return hr;

	INetFwRule* r = nullptr;
	hr = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), (void**)&r);
	if (FAILED(hr) || ! r)
		return FAILED(hr) ? hr : E_FAIL;

	BSTR name = SysAllocString(op.name.c_str());
	BSTR group = SysAllocString(ZT_WINFW_RULE_GROUP);
	BSTR icmp = SysAllocString(L"*");
	BSTR addr = SysAllocString(op.localAddress.c_str());

	r->put_Name(name);
	r->put_Grouping(group);
	r->put_Protocol(op.v6 ? 58 : 1);   // must be set before ICMP types
	r->put_IcmpTypesAndCodes(icmp);
	r->put_LocalAddresses(addr);
	r->put_Direction(NET_FW_RULE_DIR_IN);
	r->put_Action(NET_FW_ACTION_ALLOW);
	r->put_Profiles(NET_FW_PROFILE2_ALL);
	r->put_Enabled(VARIANT_TRUE);
	hr = rules->Add(r);

	SysFreeString(addr);
	SysFreeString(icmp);
	SysFreeString(group);
	SysFreeString(name);
	r->Release();
	return hr;
}

HRESULT execute(const Op& op)
{
	INetFwPolicy2* policy = nullptr;
	HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), (void**)&policy);
	if (FAILED(hr) || ! policy)
		return FAILED(hr) ? hr : E_FAIL;

	INetFwRules* rules = nullptr;
	hr = policy->get_Rules(&rules);
	if (SUCCEEDED(hr) && rules) {
		switch (op.type) {
			case OP_ADD:
				hr = addRule(rules, op);
				break;
			case OP_REMOVE_EXACT:
				hr = removeRules(rules, op.name, false);
				break;
			case OP_REMOVE_PREFIX:
				hr = removeRules(rules, op.name, true);
				break;
		}
		rules->Release();
	}
	else if (SUCCEEDED(hr)) {
		hr = E_FAIL;
	}
	policy->Release();
	return hr;
}

void threadMain()
{
	CoInitializeEx(nullptr, COINIT_MULTITHREADED);

	for (;;) {
		Op op;
		{
			std::unique_lock<std::mutex> l(s_lock);
			s_workCond.wait(l, [] { return ! s_queue.empty(); });
			op = s_queue.front();
			s_queue.pop_front();
			s_busy = true;
		}

		// The firewall service may not be ready yet right after boot, so retry a few times.
		for (int attempt = 0; attempt < ZT_WINFW_MAX_ATTEMPTS; ++attempt) {
			const HRESULT hr = execute(op);
			if (SUCCEEDED(hr))
				break;
#ifdef ZT_DEBUG
			fprintf(stderr, "WinFWHelper: firewall operation failed (0x%.8lx), attempt %d" ZT_EOL_S, (unsigned long)hr, attempt + 1);
#endif
			std::this_thread::sleep_for(std::chrono::milliseconds(1000 * (attempt + 1)));
		}

		{
			std::lock_guard<std::mutex> l(s_lock);
			s_busy = false;
			if (s_queue.empty())
				s_idleCond.notify_all();
		}
	}
}

void enqueue(const Op& op)
{
	std::lock_guard<std::mutex> l(s_lock);
	s_queue.push_back(op);
	if (! s_threadStarted) {
		s_threadStarted = true;
		std::thread(threadMain).detach();
	}
	s_workCond.notify_one();
}

}	// anonymous namespace

void WinFWHelper::newICMPRule(const InetAddress& ip, uint64_t nwid)
{
	// allows icmp, scoped to a specific local ip address
	if (! (ip.isV4() || ip.isV6()))
		return;
	char ipbuf[64];
	Op op;
	op.type = OP_ADD;
	op.name = ruleName(ip, nwid);
	op.localAddress = widen(ip.toIpString(ipbuf));
	op.v6 = ip.isV6();
	enqueue(op);
}

void WinFWHelper::removeICMPRule(const InetAddress& ip, uint64_t nwid)
{
	// removes all rules for this ip address
	if (! (ip.isV4() || ip.isV6()))
		return;
	Op op;
	op.type = OP_REMOVE_EXACT;
	op.name = ruleName(ip, nwid);
	op.v6 = ip.isV6();
	enqueue(op);
}

void WinFWHelper::removeICMPRules(uint64_t nwid)
{
	// removes all icmp firewall rules for this network
	Op op;
	op.type = OP_REMOVE_PREFIX;
	op.v6 = false;
	op.name = rulePrefix(false, nwid);
	enqueue(op);
	op.name = rulePrefix(true, nwid);
	enqueue(op);
}

void WinFWHelper::removeICMPRules()
{
	// removes all icmp firewall rules for all networks
	Op op;
	op.type = OP_REMOVE_PREFIX;
	op.v6 = false;
	op.name = widen(ZT_WINFW_RULE_PREFIX);
	enqueue(op);
}

bool WinFWHelper::flush(unsigned int timeoutMs)
{
	std::unique_lock<std::mutex> l(s_lock);
	return s_idleCond.wait_for(l, std::chrono::milliseconds(timeoutMs), [] { return s_queue.empty() && ! s_busy; });
}

}	// namespace ZeroTier
