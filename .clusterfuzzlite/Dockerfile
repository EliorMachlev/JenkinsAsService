# The base image ClusterFuzzLite provides for Python targets (Atheris, PyInstaller and the build helpers
# are in it), pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:3644bf12da09a918fcbb3aacfc55e137300169cac657a1e33be3008fa4787ccc

COPY . $SRC/JenkinsAsService
WORKDIR $SRC/JenkinsAsService
COPY .clusterfuzzlite/build.sh $SRC/

# Healthy means the image holds the script ClusterFuzzLite runs to build the fuzzers.
HEALTHCHECK CMD test -s "$SRC/build.sh"
