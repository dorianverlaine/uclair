// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Outbound HAProxy PROXY protocol wire version (#345, #346).

use serde::{Deserialize, Serialize};

/// 🪪 Outbound HAProxy PROXY protocol wire version (#345, #346).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyProtocolVersion {
    #[serde(rename = "v1")]
    V1,
    #[serde(rename = "v2")]
    V2,
}
