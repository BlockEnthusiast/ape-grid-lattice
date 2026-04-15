from setuptools import find_packages, setup

extras_require = {
    "test": [
        "pytest>=6.0",
        "pytest-cov",
        "pytest-xdist",
        "hypothesis>=6.2.0,<7.0",
    ],
    "lint": [
        "black>=24.0.0",
        "mypy>=1.10",
        "flake8>=7.0.0",
        "isort>=5.13.0",
    ],
    "doc": ["Sphinx>=6.0"],
    "dev": ["IPython", "ipdb", "pre-commit"],
}

extras_require["dev"] = (
    extras_require["test"]
    + extras_require["lint"]
    + extras_require["doc"]
    + extras_require["dev"]
)

with open("README.md") as readme:
    long_description = readme.read()

setup(
    name="ape-grid",
    version="0.1.0",
    description="ape-grid: Plugin for the Ape Framework to integrate with Grid hardware wallets",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="ApeWorX Ltd.",
    author_email="admin@apeworx.io",
    url="https://github.com/ApeWorX/ape-grid",
    include_package_data=True,
    install_requires=[
        "eth-ape>=0.8.0,<0.9",
        "click>=8.1.0",
        "eth-account",
        "eth-utils",
        "eth-pydantic-types",
        "eip712",
        "rich",
        "cryptography>=42.0.0",
        "requests>=2.31.0",
    ],
    python_requires=">=3.10,<4",
    extras_require=extras_require,
    py_modules=["ape_grid"],
    license="MIT",
    zip_safe=False,
    keywords="ethereum apeworx ape grid hardware-wallet plugin",
    packages=find_packages(exclude=["tests", "tests.*"]),
    package_data={"ape_grid": ["py.typed"]},
    entry_points={
        "ape_cli_subcommands": [
            "ape_grid=ape_grid._cli:cli",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Natural Language :: English",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
