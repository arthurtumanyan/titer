# Deploying titer

The deployment guide is part of the handbook (docs/HANDBOOK.md, Part IV). Each section of this file names the chapter that describes its subject.

## Production checklist

In the handbook: [chapter 15, "Checks"](handbook/15-service.md#checks), "Before a machine takes traffic" (the checklist and the `dst` rule that keeps a proxy's clients off titer's machine).

## Sizing

In the handbook: [chapter 19, "What is needed"](handbook/19-containers-fleets.md#what-is-needed) (memory per connection, flow, list name and rule; CPU and throughput from docs/BENCHMARKS.md).

## Several instances

In the handbook: [chapter 19, "Files"](handbook/19-containers-fleets.md#files) (titer@.service, the directories of each instance).

## Containers

In the handbook: [chapter 19](handbook/19-containers-fleets.md) (the image, what each listener mode needs in a container, `make container-test`).

## Kubernetes

In the handbook: [chapter 19](handbook/19-containers-fleets.md) (a gateway Deployment behind a Service, a sidecar, a node gateway, ConfigMaps and probes, the drain in `preStop`; run in a kind cluster by tests/integ/test_kube.py).

## Fleets

In the handbook: [chapter 19](handbook/19-containers-fleets.md) (two titers from one Redis, a PUBLISH, the totals of both) and [chapter 12](handbook/12-host-lists.md) (the sources themselves).

## Upgrades and rollback

In the handbook: [chapter 16, "Logs and Grafana"](handbook/16-upgrades.md#logs-and-grafana) (package upgrades and rollback per way of running titer, a fleet-wide upgrade).

## Several customers on one service

In the handbook: [chapter 19, "Files"](handbook/19-containers-fleets.md#files) (one instance per customer, or one listener per customer with its own rules).

