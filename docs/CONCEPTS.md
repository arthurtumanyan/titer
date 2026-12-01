# titer concepts

The concepts are described in the handbook (docs/HANDBOOK.md): what titer decides and from which bytes is chapter 1, the rule model chapters 11 and 12. Each heading below names the chapter that describes its subject. The inner workings (threads, timers, memory) are in docs/ARCHITECTURE.md.

Contents: [What titer is](#what-titer-is) · [The bytes titer reads](#the-bytes-titer-reads) · [What "never decrypts" implies](#what-never-decrypts-implies) · [Listener modes](#listener-modes) · [The rule model](#the-rule-model) · [Host lists and rule sources](#host-lists-and-rule-sources) · [One connection, start to end](#one-connection-start-to-end) · [Use in security and network research](#use-in-security-and-network-research)

## What titer is

In the handbook: [chapter 1](handbook/01-what-titer-is.md).

## The bytes titer reads

In the handbook: [chapter 1, "The bytes titer reads"](handbook/01-what-titer-is.md#the-bytes-titer-reads).

## What "never decrypts" implies

In the handbook: [chapter 1, "What never decrypts implies"](handbook/01-what-titer-is.md#what-never-decrypts-implies).

## Listener modes

In the handbook: [chapter 1, "Listener modes"](handbook/01-what-titer-is.md#listener-modes); each mode has its chapter (4 to 10) with its diagram.

### transparent

In the handbook: [chapter 6](handbook/06-transparent.md).

### tproxy

In the handbook: [chapter 7](handbook/07-tproxy-quic.md).

### quic

In the handbook: [chapter 7](handbook/07-tproxy-quic.md).

### reverse

In the handbook: [chapter 8](handbook/08-sni-reverse.md).

### sni

In the handbook: [chapter 8](handbook/08-sni-reverse.md).

### proxy

In the handbook: [chapter 4](handbook/04-http-proxy.md).

### socks

In the handbook: [chapter 5](handbook/05-socks5.md).

### dns

In the handbook: [chapter 9](handbook/09-dns.md).

## The rule model

In the handbook: [chapter 11](handbook/11-rule-model.md) (the order of the rules, every condition and action, `titer --match`, what open connections keep: chapter 13).

## Host lists and rule sources

In the handbook: [chapter 12](handbook/12-host-lists.md) (host lists, their formats, and rules and lists from files, Redis and Riak).

## One connection, start to end

In the handbook: [chapter 1, "One connection, start to end"](handbook/01-what-titer-is.md#one-connection-start-to-end).

## Use in security and network research

In the handbook: [chapter 1, "Use in security and network research"](handbook/01-what-titer-is.md#use-in-security-and-network-research).
