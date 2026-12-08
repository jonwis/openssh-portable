/*
 * Author: NoMachine <developers@nomachine.com>
 *
 * Author: Bryan Berns <berns@uwalumni.com>
 *   Normalized and optimized login routines and added support for
 *   internet-linked accounts.
 *
 * Copyright (c) 2009, 2011 NoMachine
 * All rights reserved
 *
 * Support functions and system calls' replacements needed to let the
 * software run on Win32 based operating systems.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <Windows.h>
#include <stdio.h>
#include <LM.h>
#include <sddl.h>
#include <DsGetDC.h>
#define SECURITY_WIN32
#include <security.h>

#include "inc\pwd.h"
#include "inc\grp.h"
#include "inc\utf.h"
#include "misc_internal.h"
#include "debug.h"

static struct passwd pw;
static char* pw_shellpath = NULL;
char* shell_command_option = NULL;
char* shell_arguments = NULL;
BOOLEAN arg_escape = TRUE;

static int
read_shell_string(HKEY key, const wchar_t *name, wchar_t *buf, DWORD bytes)
{
	LSTATUS status = RegGetValueW(key, NULL, name,
	    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
	    NULL, buf, &bytes);

	if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND &&
	    status != ERROR_PATH_NOT_FOUND)
		error_f("RegGetValueW() failed for %ls: %ld", name, status);
	return status == ERROR_SUCCESS && buf[0] != L'\0';
}

/* A registry shell and its companion options must come from the same key. */
static HKEY
open_shell_key(HKEY root, wchar_t *path, DWORD bytes)
{
	HKEY key = NULL;
	LSTATUS status;

	if (root == NULL)
		return NULL;
	status = RegOpenKeyExW(root, SSH_REGISTRY_ROOT, 0,
	    KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
	if (status == ERROR_SUCCESS) {
		if (read_shell_string(key, L"DefaultShell", path, bytes))
			return key;
		RegCloseKey(key);
	} else if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
		error_f("Cannot open %s\\SOFTWARE\\OpenSSH: %ld",
		    root == HKEY_LOCAL_MACHINE ? "HKLM" : "user hive", status);
	return NULL;
}

/* returns 0 on success, and -1 with errno set on failure */
static int
select_defaultshell(HKEY user_key, const char *configured_shell, char **shellpath)
{
	HKEY reg_key = 0;
	int ret = -1;
	DWORD escape_option = 1, size = sizeof(escape_option);
	LSTATUS status;
	wchar_t path_buf[PATH_MAX], option_buf[PATH_MAX], arg_buf[PATH_MAX];
	char *pw_shellpath_local = NULL, *command_option_local = NULL, *shell_arguments_local = NULL;

	errno = 0;

	path_buf[0] = L'\0';
	option_buf[0] = L'\0';
	arg_buf[0] = L'\0';

	if (configured_shell != NULL) {
		if ((pw_shellpath_local = _strdup(configured_shell)) == NULL)
			goto cleanup;
		goto selected;
	}

	if ((reg_key = open_shell_key(user_key, path_buf, sizeof(path_buf))) == NULL)
		reg_key = open_shell_key(HKEY_LOCAL_MACHINE, path_buf, sizeof(path_buf));
	if (reg_key != NULL) {
		if (!read_shell_string(reg_key, L"DefaultShellCommandOption",
		    option_buf, sizeof(option_buf)))
			option_buf[0] = L'\0';

		if (!read_shell_string(reg_key, L"DefaultShellArguments",
		    arg_buf, sizeof(arg_buf)))
			arg_buf[0] = L'\0';

		status = RegGetValueW(reg_key, NULL, L"DefaultShellEscapeArguments",
		    RRF_RT_REG_DWORD, NULL, &escape_option, &size);
		if (status != ERROR_SUCCESS) {
			if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
				error_f("Cannot read DefaultShellEscapeArguments: %ld", status);
			escape_option = 1;
		}
	} else {
		if (!GetSystemDirectoryW(path_buf, _countof(path_buf))) {
			errno = GetLastError();
			goto cleanup;
		}
		if (wcscat_s(path_buf, _countof(path_buf), L"\\cmd.exe") != 0)
			goto cleanup;
	}

	if ((pw_shellpath_local = utf16_to_utf8(path_buf)) == NULL)
		goto cleanup;

	if (option_buf[0] != L'\0')
		if ((command_option_local = utf16_to_utf8(option_buf)) == NULL)
			goto cleanup;

	if (arg_buf[0] != L'\0')
		if ((shell_arguments_local = utf16_to_utf8(arg_buf)) == NULL)
			goto cleanup;

selected:
	convertToBackslash(pw_shellpath_local);
	to_lower_case(pw_shellpath_local);
	*shellpath = pw_shellpath_local;
	pw_shellpath_local = NULL;
	free(shell_command_option);
	free(shell_arguments);
	shell_command_option = command_option_local;
	shell_arguments = shell_arguments_local;
	arg_escape = escape_option != 0;
	command_option_local = NULL;
	shell_arguments_local = NULL;

	ret = 0;
cleanup:
	if (reg_key)
		RegCloseKey(reg_key);
	if (pw_shellpath_local)
		free(pw_shellpath_local);

	if (command_option_local)
		free(command_option_local);

	if (shell_arguments_local)
		free(shell_arguments_local);

	return ret;
}

/*
 * Called only in the authenticated session process, after profile loading.
 * Address the connecting user's hive by SID, never by the service's HKCU.
 * Do not cache this selection: passwd lookups and other sessions may refer
 * to different users.
 */
int
w32_set_default_shell(struct passwd *user_pw, const char *configured_shell)
{
	BYTE sid[SECURITY_MAX_SID_SIZE];
	DWORD sid_size = sizeof(sid);
	wchar_t *name = NULL, *sid_string = NULL;
	HKEY user_key = NULL;
	LSTATUS status;
	char *shell = NULL;
	int ret = -1;

	if (configured_shell == NULL) {
		if ((name = utf8_to_utf16(user_pw->pw_name)) == NULL) {
			error_f("Cannot convert user name %s: %s",
			    user_pw->pw_name, strerror(errno));
			goto cleanup;
		}
		if (lookup_sid(name, sid, &sid_size) == NULL)
			error_f("Cannot resolve SID for user %s: %s; using machine shell",
			    user_pw->pw_name, strerror(errno));
		else if (!ConvertSidToStringSidW(sid, &sid_string))
			error_f("Cannot convert SID for user %s: %lu; using machine shell",
			    user_pw->pw_name, GetLastError());
		else {
			status = RegOpenKeyExW(HKEY_USERS, sid_string, 0,
			    KEY_READ | KEY_WOW64_64KEY, &user_key);
			if (status != ERROR_SUCCESS) {
				user_key = NULL;
				if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
					error_f("Cannot open registry hive for user %s: %ld; using machine shell",
					    user_pw->pw_name, status);
			}
		}
	}
	if (select_defaultshell(user_key, configured_shell, &shell) != 0) {
		error_f("Cannot select shell for user %s: %s",
		    user_pw->pw_name, strerror(errno));
		goto cleanup;
	}
	free(user_pw->pw_shell);
	user_pw->pw_shell = shell;
	ret = 0;

cleanup:
	free(name);
	if (sid_string)
		LocalFree(sid_string);
	if (user_key)
		RegCloseKey(user_key);
	return ret;
}

static int
set_defaultshell(void)
{
	if (pw_shellpath != NULL)
		return 0;
	return select_defaultshell(NULL, NULL, &pw_shellpath);
}


int
initialize_pw()
{
	if (set_defaultshell() != 0)
		return -1;

	if (pw.pw_shell != pw_shellpath) {
		memset(&pw, 0, sizeof(pw));
		pw.pw_shell = pw_shellpath;
		pw.pw_passwd = "\0";
		/* pw_uid = 0 for root on Unix and SSH code has specific restrictions for root
		 * that are not applicable in Windows */
		pw.pw_uid = 1;
	}
	return 0;
}

static void 
clean_pw()
{
	if (pw.pw_name)
		free(pw.pw_name);
	if (pw.pw_dir)
		free(pw.pw_dir);
	pw.pw_name = NULL;
	pw.pw_dir = NULL;
}

static int
reset_pw()
{
	if (initialize_pw() != 0)
		return -1;

	clean_pw();

	return 0;
}

static struct passwd*
get_passwd(const wchar_t * user_utf16, PSID sid)
{
	wchar_t user_resolved[DNLEN + 1 + UNLEN + 1];
	struct passwd *ret = NULL;
	wchar_t *sid_string = NULL, *tmp = NULL, *user_utf16_modified = NULL;
	wchar_t reg_path[PATH_MAX], profile_home[PATH_MAX], profile_home_exp[PATH_MAX];
	DWORD reg_path_len = PATH_MAX;
	HKEY reg_key = 0;	
	
	BYTE binary_sid[SECURITY_MAX_SID_SIZE];
	DWORD sid_size = ARRAYSIZE(binary_sid);
	WCHAR domain_name[DNLEN + 1] = L"";
	DWORD domain_name_size = DNLEN + 1;
	SID_NAME_USE account_type = 0;

	errno = 0;
	if (reset_pw() != 0)
		return NULL;
	
	/*
	 * We support both "domain\user" and "domain/user" formats.
	 * But win32 APIs only accept domain\user format so convert it.
	 */
	if (user_utf16) {
		user_utf16_modified = _wcsdup(user_utf16);
		if (!user_utf16_modified) {
			errno = ENOMEM;
			error("%s failed to duplicate %s", __func__, user_utf16);
			goto cleanup;
		}

		if (tmp = wcsstr(user_utf16_modified, L"/"))
			*tmp = L'\\';
	}

	/* skip forward lookup on name if sid was passed in */
	if (sid != NULL)
		CopySid(sizeof(binary_sid), binary_sid, sid);
	/* else attempt to lookup the account; this will verify the account is valid and
	 * is will return its sid and the realm that owns it */
	else if (lookup_sid(user_utf16_modified, binary_sid, &sid_size) == NULL) {
		debug("%s: lookup_sid() failed: %d.", __FUNCTION__, errno);
		goto cleanup;
	}

	/* convert the binary string to a string */
	if (ConvertSidToStringSidW((PSID) binary_sid, &sid_string) == FALSE) {
		errno = errno_from_Win32LastError();
		goto cleanup;
	}

	/* lookup the account name from the sid */
	WCHAR user_name[UNLEN + 1];
	DWORD user_name_length = ARRAYSIZE(user_name);
	domain_name_size = DNLEN + 1;
	if (LookupAccountSidW(NULL, binary_sid, user_name, &user_name_length,
	    domain_name, &domain_name_size, &account_type) == 0) {
		errno = errno_from_Win32LastError();
		debug("%s: LookupAccountSid() failed: %d.", __FUNCTION__, GetLastError());
		goto cleanup;
	}

	/* verify passed account is actually a user account */
	if (account_type != SidTypeUser) {
		errno = ENOENT;
		debug3("%s: Invalid account type: %d.", __FUNCTION__, account_type);
		goto cleanup;
	}

	/* fetch the computer name so we can determine if the specified user is local or not */
	wchar_t computer_name[CNLEN + 1];
	DWORD computer_name_size = ARRAYSIZE(computer_name);
	if (GetComputerNameW(computer_name, &computer_name_size) == 0) {
		error_f("GetComputerNameW() failed with error:%d", GetLastError());
		goto cleanup;
	}

	/* if standard local user name or system account, just use name without decoration */
	const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
	if ((_wcsicmp(domain_name, computer_name) == 0) ||
		((memcmp(&nt_authority, GetSidIdentifierAuthority((PSID)binary_sid), sizeof(SID_IDENTIFIER_AUTHORITY)) == 0) &&
		 (((SID*)binary_sid)->SubAuthority[0] == SECURITY_LOCAL_SYSTEM_RID))) {
		wcscpy_s(user_resolved, ARRAYSIZE(user_resolved), user_name);
	}

	/* put any other format in sam compatible format */
	else
		swprintf_s(user_resolved, ARRAYSIZE(user_resolved), L"%s\\%s", domain_name, user_name);

	/* if one of below fails, set profile path to Windows directory */
	if (swprintf_s(reg_path, PATH_MAX, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%ls", sid_string) == -1 ||
	    RegOpenKeyExW(HKEY_LOCAL_MACHINE, reg_path, 0, STANDARD_RIGHTS_READ | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &reg_key) != 0 ||
	    RegQueryValueExW(reg_key, L"ProfileImagePath", 0, NULL, (LPBYTE)profile_home, &reg_path_len) != 0 ||
	    ExpandEnvironmentStringsW(profile_home, NULL, 0) > PATH_MAX ||
	    ExpandEnvironmentStringsW(profile_home, profile_home_exp, PATH_MAX) == 0)
		if (GetWindowsDirectoryW(profile_home_exp, PATH_MAX) == 0) {
			debug3("GetWindowsDirectoryW failed with %d", GetLastError());
			errno = EOTHER;
			goto cleanup;
		}

	/* convert to utf8, make name lowercase, and assign to output structure*/
	_wcslwr_s(user_resolved, wcslen(user_resolved) + 1);
	if ((pw.pw_name = utf16_to_utf8(user_resolved)) == NULL ||
	    (pw.pw_dir = utf16_to_utf8(profile_home_exp)) == NULL) {
		clean_pw();
		errno = ENOMEM;
		goto cleanup;
	}

	ret = &pw;

cleanup:

	if (sid_string)
		LocalFree(sid_string);
	if (reg_key)
		RegCloseKey(reg_key);

	return ret;
}

static struct passwd*
getpwnam_placeholder(const char* user) {
	wchar_t tmp_home[PATH_MAX];
	char *pw_name = NULL, *pw_dir = NULL;
	struct passwd* ret = NULL;

	if (GetWindowsDirectoryW(tmp_home, PATH_MAX) == 0) {
		debug3("GetWindowsDirectoryW failed with %d", GetLastError());
		errno = EOTHER;
		goto cleanup;
	}
	pw_name = _strdup(user);
	pw_dir = utf16_to_utf8(tmp_home);

	if (!pw_name || !pw_dir) {
		errno = ENOMEM;
		goto cleanup;
	}

	pw.pw_name = pw_name;
	pw_name = NULL;
	pw.pw_dir = pw_dir;
	pw_dir = NULL;

	ret = &pw;
cleanup:
	if (pw_name)
		free(pw_name);
	if (pw_dir)
		free(pw_dir);

	return ret;
}

char *
get_username(const PSID sid)
{
	if (!sid) {
		error_f("sid is NULL");
		return NULL;
	}

	struct passwd *p = get_passwd(NULL, sid);
	if (p && p->pw_name)
		return _strdup(p->pw_name);
	else
		return NULL;
}

struct passwd*
w32_getpwnam(const char *user_utf8)
{
	struct passwd* ret = NULL;
	wchar_t * user_utf16 = NULL;

	user_utf16 = utf8_to_utf16(user_utf8);
	if (user_utf16 == NULL) {
		errno = ENOMEM;
		return NULL;
	}

	ret = get_passwd(user_utf16, NULL);
	if (ret != NULL)
		goto done;

	/* for unpriviliged user account, create placeholder and return*/
	if (_stricmp(user_utf8, "sshd") == 0) {
		ret = getpwnam_placeholder(user_utf8);
		goto done;
	}

	/* check if custom passwd auth is enabled */
	if (get_custom_lsa_package())
		ret = getpwnam_placeholder(user_utf8);

done:
	if (user_utf16)
		free(user_utf16);
	return ret;
}

struct passwd*
w32_getpwuid(uid_t uid)
{
	struct passwd* ret = NULL;
	PSID cur_user_sid = NULL;
	
	if ((cur_user_sid = get_sid(NULL)) == NULL)
		goto cleanup;

	ret = get_passwd(NULL, cur_user_sid);

cleanup:
	if (cur_user_sid)
		free(cur_user_sid);

	return ret;
}

char *
group_from_gid(gid_t gid, int nogroup)
{
	return "-";
}

char *
user_from_uid(uid_t uid, int nouser)
{
	return "-";
}

uid_t
w32_getuid(void)
{
	return 1;
}

gid_t
getgid(void)
{
	return 0;
}

uid_t
geteuid(void)
{
	return 1;
}

gid_t
getegid(void)
{
	return 0;
}

int
setuid(uid_t uid)
{
	return 0;
}

int
setgid(gid_t gid)
{
	return 0;
}

int
seteuid(uid_t uid)
{
	return 0;
}

int
setegid(gid_t gid)
{
	return 0;
}

struct passwd *getpwent(void)
{
	return NULL;
}

void setpwent(void)
{
	return;
}

void
endpwent(void)
{
	return;
}