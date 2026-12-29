# 0177 — AsusWRT routers are read over SSH

Status: accepted
Date: 2026-12-29

## Context

Asus routers had no collector. AsusWRT has no read-only account and no documented read API. Its web API takes the
admin password; SSH takes a key.

## Decision

Read AsusWRT and AsusWRT-Merlin over SSH (`asuswrt`), with a key and a pinned host key. The commands sent are a fixed
list of reads in `internal/collector/router/asuswrt_ssh.go`; interface names and MACs from the router are checked
before they go into one. It is the first collector to use SSH. `internal/actions` is not imported.

## Consequences

The stored key can do anything on the router, so read-only rests on Rackward alone: the setup guide says so, and the
key is sealed like other secrets. The Sources page gains a multi-line `textarea` field type for it. Stock-firmware
support is not tried.
