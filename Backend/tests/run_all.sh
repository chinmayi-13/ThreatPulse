#!/bin/sh
# Run from any directory with Tomcat's Jakarta Servlet API installed.
set -eu
cd "$(dirname "$0")/../.."
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
cp="${CATALINA_HOME:-$HOME/tomcat}/lib/*:Backend/lib/*"
javac -cp "$cp" -d "$classes" Backend/src/*.java Backend/tests/*.java
for test in IngestionUtilTest ResponsePolicyTest RiskScoringTest DetectionCycleTest BlockRequestTest HardeningTest FinalHardeningTest; do
    java -cp "$classes:$cp" "$test"
done
python -m unittest discover -s ML -v
