// Copyright 2024 Adobe. All rights reserved.
// This file is licensed to you under the Apache License, Version 2.0
// or the MIT license, at your option.

//! Conditional Send/Sync for WASM compatibility.
//! On wasm32 these traits are no-ops so types don't need to implement Send/Sync.

pub use cimpl::maybe_send_sync::{MaybeSend, MaybeSync};

/// Trait alias for `Signer + MaybeSend + MaybeSync` so it can be used in a trait object.
pub trait C2paSignerObject: c2pa::Signer + MaybeSend + MaybeSync {}

impl<T: c2pa::Signer + MaybeSend + MaybeSync> C2paSignerObject for T {}
