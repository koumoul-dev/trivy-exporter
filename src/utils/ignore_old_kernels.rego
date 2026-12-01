package trivy

import rego.v1

default ignore := false

ignore if {
    # Match any kernel-related package (image, headers, modules)
    kernel_prefixes := ["linux-image-", "linux-headers-", "linux-modules-"]
    some prefix in kernel_prefixes
    startswith(input.PkgName, prefix)

    # Ignore if the package version does NOT match our injected 'current_kernel' data
    not contains(input.PkgName, "{{current_kernel}}")
}
