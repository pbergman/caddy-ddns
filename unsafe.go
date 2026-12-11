package dyndns_handler

import (
	"reflect"
	"unsafe"
)

// readUnexportedField extracts an unexported field value from a struct pointer.
//
// Used to access internal Caddy TLS fields (such as tls.dns and DNSChallengeConfig.solver)
// that do not expose public getters. Reusing the existing instance rather than loading
// a duplicate module preserves its internal locks, state, and potential caches.
func readUnexportedField[T any](ptr any, fieldName string) (T, bool) {

	var zero T

	if ptr == nil {
		return zero, false
	}

	var value = reflect.ValueOf(ptr)

	if value.Kind() != reflect.Ptr || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return zero, false
	}

	var field = value.Elem().FieldByName(fieldName)

	if false == field.IsValid() {
		return zero, false
	}

	switch field.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if field.IsNil() {
			return zero, false
		}
	}

	if x, o := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface().(T); o {
		return x, true
	}

	return zero, false
}
