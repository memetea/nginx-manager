.DEFAULT_GOAL := build

BASH ?= bash
GO ?= go
VERSION ?= dev
PREFIX ?= /usr/local
DESTDIR ?=

export GO VERSION PREFIX DESTDIR

.PHONY: build install

build:
	"$(BASH)" scripts/build.sh

# Use the existing native-architecture binary; installation does not require Go.
install:
	"$(BASH)" scripts/install.sh
