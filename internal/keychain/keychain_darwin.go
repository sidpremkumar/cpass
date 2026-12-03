// Package keychain stores small secrets in the macOS login keychain.
//
// Items are deliberately NOT synchronizable: iCloud Keychain sync requires a
// provisioning-profile entitlement that a Homebrew-distributed CLI can't have.
// cpass uses this keychain only to cache each Mac's vault key locally.
package keychain

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>

static CFMutableDictionaryRef cpassQuery(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(s);
	CFRelease(a);
	return q;
}

static OSStatus cpassSet(const char *service, const char *account, const char *label,
                         const void *data, int len) {
	CFMutableDictionaryRef q = cpassQuery(service, account);
	CFDataRef d = CFDataCreate(NULL, (const UInt8 *)data, len);

	CFMutableDictionaryRef upd = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(upd, kSecValueData, d);
	OSStatus st = SecItemUpdate(q, upd);
	CFRelease(upd);

	if (st == errSecItemNotFound) {
		CFStringRef l = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
		CFDictionarySetValue(q, kSecAttrLabel, l);
		CFDictionarySetValue(q, kSecValueData, d);
		st = SecItemAdd(q, NULL);
		CFRelease(l);
	}
	CFRelease(d);
	CFRelease(q);
	return st;
}

static OSStatus cpassGet(const char *service, const char *account, void **out, int *outLen) {
	CFMutableDictionaryRef q = cpassQuery(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q);
	if (st != errSecSuccess) return st;

	CFDataRef d = (CFDataRef)res;
	CFIndex n = CFDataGetLength(d);
	*out = malloc(n > 0 ? n : 1);
	memcpy(*out, CFDataGetBytePtr(d), n);
	*outLen = (int)n;
	CFRelease(res);
	return st;
}

static OSStatus cpassDelete(const char *service, const char *account) {
	CFMutableDictionaryRef q = cpassQuery(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

static char *cpassErr(OSStatus st) {
	CFStringRef msg = SecCopyErrorMessageString(st, NULL);
	if (msg == NULL) return NULL;
	CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength(msg), kCFStringEncodingUTF8) + 1;
	char *buf = malloc(max);
	if (!CFStringGetCString(msg, buf, max, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(msg);
	return buf;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// ErrNotFound is returned when no matching keychain item exists.
var ErrNotFound = errors.New("keychain item not found")

func statusErr(op string, st C.OSStatus) error {
	if st == C.errSecItemNotFound {
		return ErrNotFound
	}
	msg := ""
	if cmsg := C.cpassErr(st); cmsg != nil {
		msg = C.GoString(cmsg)
		C.free(unsafe.Pointer(cmsg))
	}
	return fmt.Errorf("keychain %s failed (OSStatus %d): %s", op, int(st), msg)
}

// Set creates or replaces a generic password item.
func Set(service, account, label string, data []byte) error {
	cs, ca, cl := C.CString(service), C.CString(account), C.CString(label)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	defer C.free(unsafe.Pointer(cl))

	cdata := C.CBytes(data)
	defer C.free(cdata)

	if st := C.cpassSet(cs, ca, cl, cdata, C.int(len(data))); st != C.errSecSuccess {
		return statusErr("write", st)
	}
	return nil
}

// Get returns the data stored for service/account.
func Get(service, account string) ([]byte, error) {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))

	var out unsafe.Pointer
	var n C.int
	if st := C.cpassGet(cs, ca, &out, &n); st != C.errSecSuccess {
		return nil, statusErr("read", st)
	}
	defer C.free(out)
	return C.GoBytes(out, n), nil
}

// Delete removes the item. Deleting a missing item returns ErrNotFound.
func Delete(service, account string) error {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))

	if st := C.cpassDelete(cs, ca); st != C.errSecSuccess {
		return statusErr("delete", st)
	}
	return nil
}
