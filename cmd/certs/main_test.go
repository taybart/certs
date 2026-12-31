package main

import (
	"reflect"
	"testing"
)

func TestSplitDNSNames(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"single", "example.com", []string{"example.com"}},
		{"multiple", "example.com,www.example.com,api.example.com", []string{"example.com", "www.example.com", "api.example.com"}},
		{"trims whitespace", "example.com, www.example.com , api.example.com", []string{"example.com", "www.example.com", "api.example.com"}},
		{"skips empty", "example.com,,www.example.com,", []string{"example.com", "www.example.com"}},
		{"empty input", "", []string{}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := splitDNSNames(c.input)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("splitDNSNames(%q) = %v, want %v", c.input, got, c.want)
			}
		})
	}
}
