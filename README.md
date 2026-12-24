# MiniDocker

MiniDocker is an educational Linux container runtime built in C as an Operating Systems Lab project. It combines Linux kernel mechanisms with a command-line interface and a web dashboard for managing containers.

## Features

- Container lifecycle management through a custom CLI
- Process, filesystem, and network isolation using Linux namespaces
- CPU and memory limits using cgroups v2
- Layered container filesystems using OverlayFS
- Virtual Ethernet networking through veth pairs and a Linux bridge
- Host port publishing for containerized web applications
- Filesystem snapshot and restore
- Web dashboard for monitoring containers and updating resource limits

## Tech stack

C, Python, HTML, CSS, JavaScript, Linux, and WSL2

## Project structure

```text
MiniDocker/
├── src/
│   ├── main.c
│   ├── cli.c
│   ├── ports.c
│   ├── inspect.c
│   └── update.c
└── dashboard/
    ├── server.py
    └── index.html
```

## Project context

Developed for the Operating Systems Lab (BITE303P) at Vellore Institute of Technology.

MiniDocker is an educational prototype designed to demonstrate core containerization concepts. It is not a production replacement for Docker.
