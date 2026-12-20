#include "ntdll_hooks.h"
#include <string.h>

typedef BOOL (WINAPI *WriteFileFn)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *WriteConsoleFn)(HANDLE, const VOID *, DWORD, LPDWORD, LPVOID);
static WriteFileFn originalWriteFile;
static WriteConsoleFn originalWriteConsoleA;
static WriteConsoleFn originalWriteConsoleW;
static SRWLOCK consoleLock = SRWLOCK_INIT;
static __declspec(thread) int insideConsoleWrite;

typedef struct {
	HANDLE handle;
	WORD defaults;
	WCHAR pending[64];
	unsigned count;
} ConsoleState;
static ConsoleState states[2];

SFMC_API void SfmcSetConsoleOriginals(void *writeFile, void *writeA, void *writeW)
{
	originalWriteFile = (WriteFileFn)writeFile;
	originalWriteConsoleA = (WriteConsoleFn)writeA;
	originalWriteConsoleW = (WriteConsoleFn)writeW;
}

static BOOL writePart(int kind, HANDLE h, const void *buffer, DWORD count)
{
	DWORD written = 0;
	if (!count) return TRUE;
	if (kind == 0) return originalWriteFile(h, buffer, count, &written, NULL) && written == count;
	if (kind == 1) return originalWriteConsoleA(h, buffer, count, &written, NULL) && written == count;
	return originalWriteConsoleW(h, buffer, count, &written, NULL) && written == count;
}

static WORD colorBits(unsigned n, BOOL background)
{
	WORD bits = 0;
	if (n & 1) bits |= FOREGROUND_RED;
	if (n & 2) bits |= FOREGROUND_GREEN;
	if (n & 4) bits |= FOREGROUND_BLUE;
	return background ? (WORD)(bits << 4) : bits;
}

static BOOL setColors(HANDLE h, ConsoleState *state)
{
	CONSOLE_SCREEN_BUFFER_INFO info;
	WORD attr;
	unsigned number = 0;
	BOOL hasNumber = FALSE;
	if (!GetConsoleScreenBufferInfo(h, &info)) return FALSE;
	attr = info.wAttributes;
	for (unsigned i = 2; i < state->count; i++) {
		WCHAR c = state->pending[i];
		if (c >= L'0' && c <= L'9') { number = number * 10 + (c - L'0'); hasNumber = TRUE; continue; }
		if (c != L';' && c != L'm') return TRUE;
		unsigned code = hasNumber ? number : 0;
		if (code == 0) attr = state->defaults;
		else if (code == 1) attr |= FOREGROUND_INTENSITY;
		else if (code == 2 || code == 22) attr &= (WORD)~FOREGROUND_INTENSITY;
		else if (code == 39) attr = (WORD)((attr & ~0x0f) | (state->defaults & 0x0f));
		else if (code == 49) attr = (WORD)((attr & ~0xf0) | (state->defaults & 0xf0));
		else if (code >= 30 && code <= 37) attr = (WORD)((attr & ~0x07) | colorBits(code - 30, FALSE));
		else if (code >= 40 && code <= 47) attr = (WORD)((attr & ~0x70) | colorBits(code - 40, TRUE));
		else if (code >= 90 && code <= 97) attr = (WORD)((attr & ~0x0f) | FOREGROUND_INTENSITY | colorBits(code - 90, FALSE));
		else if (code >= 100 && code <= 107) attr = (WORD)((attr & ~0xf0) | BACKGROUND_INTENSITY | colorBits(code - 100, TRUE));
		number = 0; hasNumber = FALSE;
	}
	return SetConsoleTextAttribute(h, attr);
}

static BOOL flushPending(int kind, HANDLE h, ConsoleState *state)
{
	if (kind == 2) return writePart(kind, h, state->pending, state->count);
	char bytes[64];
	for (unsigned i = 0; i < state->count; i++) bytes[i] = (char)state->pending[i];
	return writePart(kind, h, bytes, state->count);
}

static BOOL process(int kind, HANDLE h, const void *buffer, DWORD count, LPDWORD written)
{
	DWORD mode;
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE), err = GetStdHandle(STD_ERROR_HANDLE);
	if ((h != out && h != err) || !GetConsoleMode(h, &mode) || (mode & 4)) return FALSE;
	AcquireSRWLockExclusive(&consoleLock);
	ConsoleState *state = &states[h == out ? 0 : 1];
	if (state->handle != h) {
		CONSOLE_SCREEN_BUFFER_INFO info;
		memset(state, 0, sizeof(*state));
		state->handle = h;
		if (!GetConsoleScreenBufferInfo(h, &info)) { ReleaseSRWLockExclusive(&consoleLock); return FALSE; }
		state->defaults = info.wAttributes;
	}
	DWORD start = 0;
	BOOL ok = TRUE;
	for (DWORD i = 0; i < count && ok; i++) {
		WCHAR c = kind == 2 ? ((const WCHAR *)buffer)[i] : ((const unsigned char *)buffer)[i];
		if (!state->count && c != 27) continue;
		if (!state->count) {
			const BYTE *part = (const BYTE *)buffer + (size_t)start * (kind == 2 ? sizeof(WCHAR) : 1);
			ok = writePart(kind, h, part, i - start);
		}
		if (!ok) break;
		state->pending[state->count++] = c;
		if (state->count == 2 && c != L'[') {
			ok = flushPending(kind, h, state); state->count = 0;
		} else if (state->count > 2 && c == L'm') {
			ok = setColors(h, state); state->count = 0;
		} else if (state->count > 2 && !((c >= L'0' && c <= L'9') || c == L';')) {
			ok = flushPending(kind, h, state); state->count = 0;
		} else if (state->count == 64) {
			ok = flushPending(kind, h, state); state->count = 0;
		}
		start = i + 1;
	}
	if (ok) {
		const BYTE *part = (const BYTE *)buffer + (size_t)start * (kind == 2 ? sizeof(WCHAR) : 1);
		ok = writePart(kind, h, part, count - start);
	}
	if (written) *written = ok ? count : 0;
	ReleaseSRWLockExclusive(&consoleLock);
	return TRUE;
}

SFMC_API BOOL WINAPI Stub_ConsoleWriteFile(HANDLE h, LPCVOID buffer, DWORD count, LPDWORD written, LPOVERLAPPED overlapped)
{
	DWORD actual = 0;
	if (!insideConsoleWrite && buffer && !overlapped) {
		insideConsoleWrite++;
		BOOL handled = process(0, h, buffer, count, &actual);
		insideConsoleWrite--;
		if (handled) { if (written) *written = actual; return actual == count; }
	}
	return originalWriteFile(h, buffer, count, written, overlapped);
}
SFMC_API BOOL WINAPI Stub_ConsoleWriteA(HANDLE h, const VOID *buffer, DWORD count, LPDWORD written, LPVOID reserved)
{
	DWORD actual = 0;
	if (!insideConsoleWrite && buffer && !reserved) {
		insideConsoleWrite++;
		BOOL handled = process(1, h, buffer, count, &actual);
		insideConsoleWrite--;
		if (handled) { if (written) *written = actual; return actual == count; }
	}
	return originalWriteConsoleA(h, buffer, count, written, reserved);
}
SFMC_API BOOL WINAPI Stub_ConsoleWriteW(HANDLE h, const VOID *buffer, DWORD count, LPDWORD written, LPVOID reserved)
{
	DWORD actual = 0;
	if (!insideConsoleWrite && buffer && !reserved) {
		insideConsoleWrite++;
		BOOL handled = process(2, h, buffer, count, &actual);
		insideConsoleWrite--;
		if (handled) { if (written) *written = actual; return actual == count; }
	}
	return originalWriteConsoleW(h, buffer, count, written, reserved);
}
