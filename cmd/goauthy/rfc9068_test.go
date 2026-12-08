package main

import (
	"testing"
)

func TestRFC9068ATJWTFromEnv(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
		bad   bool
	}{
		{name: "default", want: false},
		{name: "enabled", value: "true", want: true},
		{name: "disabled", value: "false", want: false},
		{name: "invalid", value: "yes", bad: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := rfc9068ATJWTFromEnv(func(name string) string {
				if name == "GOAUTHY_RFC9068_AT_JWT" {
					return test.value
				}
				return ""
			})
			if test.bad {
				if err == nil {
					t.Fatal("invalid boolean was accepted")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("got=%v want=%v err=%v", got, test.want, err)
			}
		})
	}
}
