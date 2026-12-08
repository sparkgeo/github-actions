# Each FROM below is unpinned or unverifiable; run.sh asserts the lines.
ARG BASE=python:3.12
ARG EMPTY=
FROM ${BASE:-python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}
FROM \
  alpine:3.19
FROM ${UNDECLARED}
FROM ${EMPTY:+python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}
FROM python:3.12@sha256:abc
# a stage ARG is not visible to a later FROM: Docker uses the global default
ARG BASE=python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
FROM ${BASE}
