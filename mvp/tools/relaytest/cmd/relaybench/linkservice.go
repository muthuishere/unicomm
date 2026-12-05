package main

import "fmt"

type linkservice struct{}

func newLinkservice(dir string) (*linkservice, error) { return nil, fmt.Errorf("not implemented yet") }
func (l *linkservice) close()                         {}
func (l *linkservice) start(n int) (*instance, error) { return nil, fmt.Errorf("not implemented") }
