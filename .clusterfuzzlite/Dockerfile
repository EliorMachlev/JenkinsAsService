# The base image ClusterFuzzLite provides for Python targets (Atheris, PyInstaller and the build helpers
# are in it), pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:1acf413501a9ade1fcce38e141845912d816a63c5397a2fa50b279c211ef5151

COPY . $SRC/JenkinsAsService
WORKDIR $SRC/JenkinsAsService
COPY .clusterfuzzlite/build.sh $SRC/

# Healthy means the image holds the script ClusterFuzzLite runs to build the fuzzers.
HEALTHCHECK CMD test -s "$SRC/build.sh"
