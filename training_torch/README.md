
# Whetstone PyTorch Backend

A separate PyTorch training backend intended to extend Whetstone compatibility to Windows and NVIDIA CUDA systems.

The original MLX implementation in `training/` remains unchanged. This backend reuses Whetstone's existing model configuration and verified dataset infrastructure.

## Current status

Experimental implementation. Not yet validated for full training parity or production use.

Implemented:
- PyTorch decoder-only Transformer
- RMSNorm, rotary embeddings, grouped-query attention and SwiGLU
- Tied token embeddings
- Adapter for the existing Whetstone dataset
- AdamW training loop with gradient accumulation and clipping
- Deterministic validation windows
- Checkpoint save/load and resume support
- Checkpoint configuration and training-schedule compatibility checks
- Latest and best-checkpoint tracking
- CPU and CUDA device selection

Validated:
- 10 PyTorch backend tests pass on Windows CPU
- Model forward/backward and cached generation
- Tied embedding output projection
- Checkpoint save/load and compatibility checks
- Synthetic training smoke test
- Deterministic validation behavior
- 75 combined tests pass, including the existing Windows adapter tests
- Wheel build includes the original MLX package and the new PyTorch backend

Still requiring validation:
- Numerical parity with the original MLX model
- FP32 master-weight behavior for reduced-precision training
- Native Windows CUDA testing on NVIDIA hardware
- Full training on a real, approved Whetstone corpus
- GPU performance and memory evaluation

## Requirements

- Python 3.10+
- PyTorch
- NumPy
- Existing Whetstone repository dependencies
- A compatible CUDA-enabled NVIDIA environment for GPU training

The backend can be tested on CPU without an NVIDIA GPU.

## Installation

From the repository root, create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

Install the project with the PyTorch training and development dependencies:

```powershell
python -m pip install -e ".[train-torch,dev]"
```

For CUDA, install the PyTorch build matching the target CUDA environment using the official PyTorch installation selector:

https://pytorch.org/get-started/locally/

## Run tests

From the repository root:

```powershell
python -m pytest training_torch/tests -v
```

To run the backend tests alongside the existing Windows adapter tests:

```powershell
python -m pytest training_torch/tests tests/test_windows_adapter.py -v
```

## Training

The training CLI accepts a model configuration and an existing Whetstone dataset:

```powershell
python -m training_torch.pretrain --help
```

Example CPU training run:

```powershell
python -m training_torch.pretrain --model tiny --data data --device cpu --max-steps 10 --out checkpoints_torch
```

CUDA example:

```powershell
python -m training_torch.pretrain --model tiny --data data --device cuda --max-steps 10 --out checkpoints_torch
```

Resume from the latest checkpoint:

```powershell
python -m training_torch.pretrain --model tiny --data data --device cuda --resume --out checkpoints_torch
```

Checkpoint output is controlled by `--out`. The latest and best checkpoints are maintained in that output directory.

## Architecture

```text
training_torch/
    __init__.py
    config.py
    data.py
    model.py
    pretrain.py
    README.md
    tests/
        test_model.py
        test_checkpoint.py
        test_training_smoke.py
        test_validation.py
```

- `config.py`: reuses the original Whetstone model and training configurations.
- `data.py`: adapts the existing verified dataset to PyTorch tensors.
- `model.py`: implements the Transformer using PyTorch modules.
- `pretrain.py`: provides the training loop, validation and checkpoint handling.
- `tests/`: tests model behavior, checkpoint handling, training smoke behavior and validation.

## Dataset integrity

The backend uses the original `training.data.Dataset` implementation through its adapter.

It does not replace or bypass the existing dataset privacy and provenance checks. Use only datasets that satisfy Whetstone's existing requirements.

## Design principle

This is an additional backend, not a replacement for MLX.

The goal is to preserve the original implementation while enabling a separately maintained PyTorch path for Windows and NVIDIA systems.
