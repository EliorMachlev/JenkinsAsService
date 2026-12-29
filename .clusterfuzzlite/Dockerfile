# The base image ClusterFuzzLite provides for Python targets (Atheris, PyInstaller and the build helpers
# are in it), pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:41fc29dfffff39ad900d784f24371df5cce64ccf4c6711f671be3a28bb46ec08

COPY . $SRC/JenkinsAsService
WORKDIR $SRC/JenkinsAsService
COPY .clusterfuzzlite/build.sh $SRC/

# Healthy means the image holds the script ClusterFuzzLite runs to build the fuzzers.
HEALTHCHECK CMD test -s "$SRC/build.sh"
