# Copyright 2026 Arm Limited
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Generated trace run header: https://github.com/Open-CMSIS-Pack/pyTS/issues/84."""

from pathlib import Path

import pytest

from pyts.domain import YamlMapping
from pyts.trace import setup_trace
from pyts.yaml_io import read_yaml, write_yaml


@pytest.mark.parametrize(
    "trace_prefix", ["", "~", None], ids=["normal", "temporary", "missing"]
)
def test_generated_trace_run_has_do_not_edit_header(
    tmp_path: Path, trace_prefix: str | None
) -> None:
    cbuild_run = tmp_path / "Blinky+Target.cbuild-run.yml"
    write_yaml(cbuild_run, {"cbuild-run": {
        "solution": "Blinky.csolution.yml",
        "target-type": "Target",
    }})
    source: YamlMapping = {"ctrace": {"setup": []}}
    if trace_prefix is not None:
        cmsis = tmp_path / ".cmsis"
        cmsis.mkdir()
        write_yaml(cmsis / f"{trace_prefix}Blinky+Target.ctrace.yml", source)

    result = setup_trace(cbuild_run)

    output = tmp_path / ".trace" / f"{trace_prefix or ''}Blinky+Target.ctrace-run.yml"
    assert Path(result.output) == output
    with output.open(encoding="utf-8") as stream:
        assert stream.readline() == "# generated file *DO NOT EDIT*\n"
    document = read_yaml(output)
    if trace_prefix is None:
        assert "error" in document["ctrace-run"]["ctrace-refs"][0]
    else:
        assert document == source
