# Test environment for scripts/ds1000/run_ds1000.py.
#
# The sandbox image has the six profiled libraries. The DS-1000 test programs
# themselves import three more (seaborn, SciPy, scikit-learn) to build inputs
# and expected results, so the trusted test harness needs them installed. The
# sandbox still refuses to import them for a solution.
ARG BASE_IMAGE=cs263-sandbox:eval-libraries
FROM ${BASE_IMAGE}

USER 0:0
RUN python -m pip install --no-cache-dir \
        "seaborn==0.13.2" "scipy==1.12.0" "scikit-learn==1.4.0" \
    && python -m pip check \
    && python -m pip freeze --all > /opt/cs263/ds1000-environment.txt
