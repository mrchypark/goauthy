package storage

import "reflect"

// IsNilDatabase detects a nil database hidden inside an interface.
func IsNilDatabase(db any) bool {
	v := reflect.ValueOf(db)
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
