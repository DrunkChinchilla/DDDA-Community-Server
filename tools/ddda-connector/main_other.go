//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("The portable connector GUI requires Windows; server and transport tests are cross-platform.")
}
