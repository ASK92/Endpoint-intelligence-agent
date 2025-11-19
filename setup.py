from setuptools import setup, find_packages

setup(
    name="endpoint-intelligence-agent",
    version="1.0.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    install_requires=[
        "cryptography>=41.0.0",
        "numpy>=1.24.0",
        "scikit-learn>=1.3.0",
        "psutil>=5.9.0",
        "requests>=2.31.0",
        "PyJWT>=2.8.0",
        "pyyaml>=6.0.1"
    ],
    python_requires=">=3.11",
)
