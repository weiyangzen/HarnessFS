#pragma once

#include <harnessfs/platform/ports/ports.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>
#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>
#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/platform/ports/w6/wave6_capability_auth_port.hpp>

namespace harnessfs::platform::ports {

using Wave6CertifiedAuthorityPort = w6::CertifiedAuthorityPort;
using ProductAxisMatrixV22 = w6::ProductAxisMatrixV22;
using ProductErasureCodecPort = w6::ProductErasureCodecPort;
using ProductPlacementResolverPort = w6::ProductPlacementResolverPort;
using ProductLayoutStorePort = w6::ProductLayoutStorePort;
using Wave6MetadataStateMachinePort = w6::Wave6MetadataStateMachinePort;
using Wave6CapabilityAuthPort = w6::Wave6CapabilityAuthPort;
using GitForgePort = w6::GitForgePort;
using TopologyAdvisorPort = w6::TopologyAdvisorPort;

}  // namespace harnessfs::platform::ports
