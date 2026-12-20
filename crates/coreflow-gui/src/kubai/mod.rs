//! Native GPUI animated Kubai Duotone icon component and zero-layout hover scope.
//!
//! Usage:
//! ```ignore
//! Button::new("my-btn")
//!     .small()
//!     .outline()
//!     .child(KubaiIcon::new("ico-my-btn", KubaiIconName::Sync).size(px(14.)))
//!     .child("Sync")
//!     .with_kubai_hover()
//! ```
//! Wrapping any interactive element (button, sidebar nav row, section bar) with
//! `.with_kubai_hover()` automatically triggers smooth 60/120fps Kubai hover animations
//! on any `KubaiIcon` inside it without requiring per-item hover state in your view model.

pub mod catalog;
pub mod engine;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Instant;

use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;

pub use catalog::KubaiIconName;
use engine::{
    DUO_BACK_MS, KubaiIconDef, PoseValues, STROKE_DRAW_STEPS, build_stroke_step_svg,
    derive_light_tone, derive_on_filled_light_tone, eval_pose, padded_paint_bounds, pose_to_matrix,
};

type FrameHoverEntry = (Hitbox, Rc<RefCell<KubaiAnimState>>);

/// Global prepaint stack tracking enclosing [`KubaiHoverArea`] hitboxes, per-frame shared
/// hover listener batching, and interned SVG cache keys so rendering hundreds of icons
/// allocates zero `format!` strings and registers at most 2 mouse listeners per frame.
#[derive(Default)]
struct KubaiHoverStack {
    hitboxes: Vec<Hitbox>,
    in_paint_phase: bool,
    frame_entries: Option<Rc<RefCell<Vec<FrameHoverEntry>>>>,
    svg_keys: HashMap<(&'static str, u8, u8), SharedString>,
}

impl Global for KubaiHoverStack {}

impl KubaiHoverStack {
    fn push(hitbox: Hitbox, cx: &mut App) {
        let g = cx.default_global::<Self>();
        g.in_paint_phase = false;
        g.frame_entries = None;
        g.hitboxes.push(hitbox);
    }

    fn pop(cx: &mut App) {
        cx.default_global::<Self>().hitboxes.pop();
    }

    fn current_in_prepaint(cx: &mut App) -> Option<Hitbox> {
        let g = cx.default_global::<Self>();
        g.in_paint_phase = false;
        g.frame_entries = None;
        g.hitboxes.last().cloned()
    }

    fn register_hover_watcher(
        hitbox: Hitbox,
        state: Rc<RefCell<KubaiAnimState>>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let g = cx.default_global::<Self>();
        if !g.in_paint_phase || g.frame_entries.is_none() {
            g.in_paint_phase = true;
            let entries = Rc::new(RefCell::new(Vec::with_capacity(32)));
            entries.borrow_mut().push((hitbox, state));
            g.frame_entries = Some(entries.clone());

            let move_entries = entries.clone();
            window.on_mouse_event(move |_: &MouseMoveEvent, phase, window, _| {
                if phase == DispatchPhase::Capture {
                    for (trigger, st) in move_entries.borrow().iter() {
                        if trigger.is_hovered(window) != st.borrow().hovered {
                            window.refresh();
                            break;
                        }
                    }
                }
            });

            window.on_mouse_event(move |_: &MouseExitEvent, phase, window, _| {
                if phase == DispatchPhase::Capture {
                    for (_, st) in entries.borrow().iter() {
                        if st.borrow().hovered {
                            window.refresh();
                            break;
                        }
                    }
                }
            });
        } else if let Some(entries) = &g.frame_entries {
            entries.borrow_mut().push((hitbox, state));
        }
    }

    fn cached_svg_key(
        icon_name: &'static str,
        layer_idx: usize,
        variant: u8,
        cx: &mut App,
    ) -> SharedString {
        let key_tuple = (icon_name, layer_idx as u8, variant);
        let g = cx.default_global::<Self>();
        if let Some(existing) = g.svg_keys.get(&key_tuple) {
            return existing.clone();
        }
        let s = match variant {
            0 => SharedString::from(format!("__kubai__{icon_name}__l{layer_idx}")),
            255 => SharedString::from(format!("__kubai__{icon_name}__l{layer_idx}__gap")),
            step => SharedString::from(format!("__kubai__{icon_name}__l{layer_idx}__w{step}")),
        };
        g.svg_keys.insert(key_tuple, s.clone());
        s
    }
}

/// Zero-layout-overhead hover scope wrapper.
///
/// Inserts a `HitboxBehavior::Normal` hitbox matching the wrapped element's exact bounds
/// during `prepaint`, allowing any nested [`KubaiIcon`] to react when the entire parent
/// control (e.g. a full `Button` or sidebar row) is hovered.
pub struct KubaiHoverArea {
    child: AnyElement,
}

impl KubaiHoverArea {
    pub fn new(child: impl IntoElement) -> Self {
        Self {
            child: child.into_any_element(),
        }
    }
}

impl Element for KubaiHoverArea {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let layout_id = self.child.request_layout(window, cx);
        (layout_id, ())
    }

    fn prepaint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let hitbox = window.insert_hitbox(bounds, HitboxBehavior::Normal);
        KubaiHoverStack::push(hitbox, cx);
        self.child.prepaint(window, cx);
        KubaiHoverStack::pop(cx);
    }

    fn paint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.child.paint(window, cx);
    }
}

/// Wraps any element in a [`KubaiHoverArea`] so hovering anywhere over it animates nested Kubai icons.
#[allow(dead_code)]
pub fn kubai_hover(child: impl IntoElement) -> KubaiHoverArea {
    KubaiHoverArea::new(child)
}

/// Fluent extension trait allowing `.with_kubai_hover()` on any `Button`, `Div`, or element.
pub trait KubaiHoverExt: IntoElement + Sized {
    fn with_kubai_hover(self) -> KubaiHoverArea {
        KubaiHoverArea::new(self)
    }
}

impl<T: IntoElement + Sized> KubaiHoverExt for T {}

/// Persistent per-instance animation state stored across frames via `window.with_element_state`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NextAnimFrame {
    None,
    Immediate,
    After(std::time::Duration),
}

struct KubaiAnimState {
    icon_name: &'static str,
    hovered: bool,
    target_on: bool,
    animating: bool,
    oneshot_return_pending: bool,
    started_at: Instant,
    duration_ms: f32,
    from: Vec<PoseValues>,
    cur: Vec<PoseValues>,
    last_active: bool,
    last_pulse_key: u64,
    ambient_started_at: Instant,
    pause_wake_scheduled: bool,
}

impl KubaiAnimState {
    fn new(def: &KubaiIconDef, active: bool, pulse_key: u64) -> Self {
        let rest: Vec<PoseValues> = def.moves.iter().map(|m| PoseValues::from(m.rest)).collect();
        let now = Instant::now();
        Self {
            icon_name: def.name,
            hovered: false,
            target_on: false,
            animating: false,
            oneshot_return_pending: false,
            started_at: now,
            duration_ms: def.hover_duration_ms(),
            from: rest.clone(),
            cur: rest,
            last_active: active,
            last_pulse_key: pulse_key,
            ambient_started_at: now,
            pause_wake_scheduled: false,
        }
    }

    fn reset_for_icon(&mut self, def: &KubaiIconDef) {
        let rest: Vec<PoseValues> = def.moves.iter().map(|m| PoseValues::from(m.rest)).collect();
        self.icon_name = def.name;
        self.from = rest.clone();
        self.cur = rest;
        self.animating = false;
        self.oneshot_return_pending = false;
        self.target_on = false;
        self.hovered = false;
        self.pause_wake_scheduled = false;
    }

    fn transition_to(&mut self, def: &KubaiIconDef, on: bool, instant: bool, now: Instant) {
        self.from = self.cur.clone();
        self.target_on = on;
        self.started_at = now;
        self.duration_ms = if on {
            def.hover_duration_ms()
        } else {
            DUO_BACK_MS
        };
        if instant || def.moves.is_empty() {
            for (idx, spec) in def.moves.iter().enumerate() {
                self.cur[idx] = eval_pose(spec, 1.0, self.from[idx], on);
            }
            self.animating = false;
        } else {
            self.animating = true;
        }
    }

    fn trigger_oneshot(&mut self, def: &KubaiIconDef, reduce_motion: bool, now: Instant) {
        if reduce_motion || def.moves.is_empty() {
            return;
        }
        self.oneshot_return_pending = true;
        self.transition_to(def, true, false, now);
    }

    /// Advances poses to `now` and returns how/when the next animation frame should be scheduled.
    fn advance(
        &mut self,
        def: &KubaiIconDef,
        now: Instant,
        ambient: bool,
        reduce_motion: bool,
    ) -> NextAnimFrame {
        if def.moves.is_empty() {
            return NextAnimFrame::None;
        }

        if self.animating {
            self.pause_wake_scheduled = false;
            if reduce_motion {
                for (idx, spec) in def.moves.iter().enumerate() {
                    self.cur[idx] = eval_pose(spec, 1.0, self.from[idx], self.target_on);
                }
                self.animating = false;
                self.oneshot_return_pending = false;
                return NextAnimFrame::None;
            }
            let elapsed_ms = now.saturating_duration_since(self.started_at).as_secs_f32() * 1000.0;
            let q = (elapsed_ms / self.duration_ms.max(1.0)).clamp(0.0, 1.0);
            for (idx, spec) in def.moves.iter().enumerate() {
                self.cur[idx] = eval_pose(spec, q, self.from[idx], self.target_on);
            }
            if q >= 1.0 {
                if self.oneshot_return_pending && self.target_on && !self.hovered {
                    self.oneshot_return_pending = false;
                    self.transition_to(def, false, false, now);
                    return NextAnimFrame::Immediate;
                }
                self.animating = false;
                self.oneshot_return_pending = false;
                return if ambient && !reduce_motion {
                    NextAnimFrame::Immediate
                } else {
                    NextAnimFrame::None
                };
            }
            return NextAnimFrame::Immediate;
        }

        // Calm ambient pulse when active/live (e.g., proxy running or probing) and not hovered.
        // During the 900ms rest pause, schedule a single timer instead of requesting 120Hz frames!
        if ambient && !self.hovered && !reduce_motion {
            let forward_ms = def.hover_duration_ms();
            let cycle_ms = forward_ms + DUO_BACK_MS + 900.0;
            let t_ms = (now
                .saturating_duration_since(self.ambient_started_at)
                .as_secs_f32()
                * 1000.0)
                % cycle_ms;
            if t_ms < forward_ms {
                self.pause_wake_scheduled = false;
                let q = (t_ms / forward_ms).clamp(0.0, 1.0);
                for (idx, spec) in def.moves.iter().enumerate() {
                    let rest = PoseValues::from(spec.rest);
                    self.cur[idx] = eval_pose(spec, q, rest, true);
                }
                return NextAnimFrame::Immediate;
            } else if t_ms < forward_ms + DUO_BACK_MS {
                self.pause_wake_scheduled = false;
                let q = ((t_ms - forward_ms) / DUO_BACK_MS).clamp(0.0, 1.0);
                for (idx, spec) in def.moves.iter().enumerate() {
                    let rest = PoseValues::from(spec.rest);
                    let peak = eval_pose(spec, 1.0, rest, true);
                    self.cur[idx] = eval_pose(spec, q, peak, false);
                }
                return NextAnimFrame::Immediate;
            } else {
                for (idx, spec) in def.moves.iter().enumerate() {
                    self.cur[idx] = PoseValues::from(spec.rest);
                }
                if !self.pause_wake_scheduled {
                    self.pause_wake_scheduled = true;
                    let remaining_ms = (cycle_ms - t_ms).ceil().max(16.0) as u64;
                    return NextAnimFrame::After(std::time::Duration::from_millis(remaining_ms));
                }
                return NextAnimFrame::None;
            }
        }

        self.pause_wake_scheduled = false;
        NextAnimFrame::None
    }
}

/// Native GPUI multi-layer animated Kubai Duotone icon element.
pub struct KubaiIcon {
    id: ElementId,
    name: KubaiIconName,
    size: Pixels,
    primary_color: Option<Hsla>,
    light_color: Option<Hsla>,
    surface_color: Option<Hsla>,
    active: bool,
    ambient: bool,
    pulse_key: u64,
    static_only: bool,
}

#[allow(dead_code)]
impl KubaiIcon {
    /// Creates a new animated Kubai Duotone icon with a stable `ElementId`.
    pub fn new(id: impl Into<ElementId>, name: KubaiIconName) -> Self {
        Self {
            id: id.into(),
            name,
            size: px(16.0),
            primary_color: None,
            light_color: None,
            surface_color: None,
            active: false,
            ambient: false,
            pulse_key: 0,
            static_only: false,
        }
    }

    /// Sets the square layout dimension of the icon (default: `16px`).
    pub fn size(mut self, size: Pixels) -> Self {
        self.size = size;
        self
    }

    /// Sets the primary accent color (`tone: "a"`). Light body (`tone: "b"`) is auto-derived
    /// unless overridden via [`Self::light_color`].
    pub fn color(mut self, color: Hsla) -> Self {
        self.primary_color = Some(color);
        self
    }

    /// Explicitly overrides the light body color (`tone: "b"`).
    pub fn light_color(mut self, color: Hsla) -> Self {
        self.light_color = Some(color);
        self
    }

    /// Sets the enclosing background surface color used for dark-mode light-tone derivation
    /// and moving `gap` halo cutouts.
    pub fn surface(mut self, color: Hsla) -> Self {
        self.surface_color = Some(color);
        self
    }

    /// Convenience preset for icons rendered on a filled primary button (`Button::primary()`).
    pub fn on_primary(mut self, cx: &App) -> Self {
        let theme = cx.theme();
        self.primary_color = Some(theme.primary_foreground);
        self.light_color = Some(derive_on_filled_light_tone(
            theme.primary_foreground,
            theme.primary,
        ));
        self.surface_color = Some(theme.primary);
        self
    }

    /// Convenience preset for icons rendered on a filled danger button (`Button::danger()`).
    pub fn on_danger(mut self, cx: &App) -> Self {
        let theme = cx.theme();
        self.primary_color = Some(theme.danger_foreground);
        self.light_color = Some(derive_on_filled_light_tone(
            theme.danger_foreground,
            theme.danger,
        ));
        self.surface_color = Some(theme.danger);
        self
    }

    /// Convenience preset for icons rendered in the sidebar (matching `theme.sidebar` surface).
    pub fn on_sidebar(mut self, selected: bool, cx: &App) -> Self {
        let theme = cx.theme();
        let surface = if selected {
            theme.sidebar_accent
        } else {
            theme.sidebar
        };
        let fg = if selected {
            theme.primary
        } else {
            theme.muted_foreground
        };
        self.primary_color = Some(fg);
        self.surface_color = Some(surface);
        self.active = selected;
        self
    }

    /// Marks the icon as active; transitioning `false -> true` triggers a crisp one-shot motion.
    pub fn active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// Enables a gentle ambient repeat cycle (e.g., for live running or syncing status).
    pub fn ambient(mut self, ambient: bool) -> Self {
        self.ambient = ambient;
        self
    }

    /// Changing `pulse_key` (e.g., toggling dark/light mode or clicking an action) triggers a
    /// one-shot Kubai micro-animation even when the icon stays visible in-place.
    pub fn pulse_key(mut self, key: u64) -> Self {
        self.pulse_key = key;
        self
    }

    /// Disables hover animation (renders rest pose only).
    pub fn static_only(mut self, static_only: bool) -> Self {
        self.static_only = static_only;
        self
    }
}

/// Shorthand constructor for [`KubaiIcon::new`].
#[allow(dead_code)]
pub fn kubai_icon(id: impl Into<ElementId>, name: KubaiIconName) -> KubaiIcon {
    KubaiIcon::new(id, name)
}

impl Element for KubaiIcon {
    type RequestLayoutState = ();
    type PrepaintState = Hitbox;

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = self.size.into();
        style.size.height = self.size.into();
        style.flex_shrink = 0.0;
        let layout_id = window.request_layout(style, [], cx);
        (layout_id, ())
    }

    fn prepaint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        if let Some(parent_hitbox) = KubaiHoverStack::current_in_prepaint(cx) {
            parent_hitbox
        } else {
            window.insert_hitbox(bounds, HitboxBehavior::Normal)
        }
    }

    fn paint(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        hitbox: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let paint_bounds = padded_paint_bounds(bounds);
        let viewport = window.viewport_size();
        if paint_bounds.origin.x + paint_bounds.size.width <= Pixels::ZERO
            || paint_bounds.origin.y + paint_bounds.size.height <= Pixels::ZERO
            || paint_bounds.origin.x >= viewport.width
            || paint_bounds.origin.y >= viewport.height
        {
            return;
        }

        let def = self.name.def();
        let theme = cx.theme();
        let is_dark = theme.mode.is_dark();
        let primary = self.primary_color.unwrap_or(theme.foreground);
        let surface = self.surface_color.unwrap_or(theme.background);
        let light = self
            .light_color
            .unwrap_or_else(|| derive_light_tone(primary, surface, is_dark));
        let reduce_motion = cx.reduce_motion() || self.static_only;
        let scale_factor = window.scale_factor();

        let state_rc = window.with_element_state(
            global_id.expect("KubaiIcon always provides an ElementId"),
            |existing: Option<Rc<RefCell<KubaiAnimState>>>, _window| {
                let rc = existing.unwrap_or_else(|| {
                    Rc::new(RefCell::new(KubaiAnimState::new(
                        def,
                        self.active,
                        self.pulse_key,
                    )))
                });
                (rc.clone(), rc)
            },
        );

        let now = Instant::now();
        let is_hovered = !self.static_only && hitbox.is_hovered(window);

        let needs_next_frame = {
            let mut state = state_rc.borrow_mut();
            if state.icon_name != def.name {
                state.reset_for_icon(def);
                state.last_active = self.active;
                state.last_pulse_key = self.pulse_key;
                if self.pulse_key != 0 {
                    state.trigger_oneshot(def, reduce_motion, now);
                }
            }

            if is_hovered != state.hovered {
                state.hovered = is_hovered;
                state.oneshot_return_pending = false;
                state.transition_to(def, is_hovered, reduce_motion, now);
            } else if !is_hovered
                && ((self.active && !state.last_active) || self.pulse_key != state.last_pulse_key)
            {
                state.trigger_oneshot(def, reduce_motion, now);
            }
            state.last_active = self.active;
            state.last_pulse_key = self.pulse_key;

            state.advance(def, now, self.ambient, reduce_motion)
        };

        if !self.static_only && !def.moves.is_empty() {
            KubaiHoverStack::register_hover_watcher(hitbox.clone(), state_rc.clone(), window, cx);
        }

        // Paint each layer with its exact composed GPU TransformationMatrix & theme-derived tone.
        let (cur_poses, all_idx) = {
            let state = state_rc.borrow();
            (state.cur.clone(), def.all_move_index())
        };
        let (all_matrix, all_alpha) = if let Some(idx) = all_idx {
            let spec = &def.moves[idx];
            let pose = cur_poses[idx];
            (
                pose_to_matrix(pose, spec.origin, def.fit_scale, bounds, scale_factor),
                if spec.animates_opacity() { pose.a } else { 1.0 },
            )
        } else {
            (TransformationMatrix::unit(), 1.0)
        };

        for (layer_idx, layer) in def.layers.iter().enumerate() {
            let layer_move = def.layer_move_index(layer.key);
            let (layer_matrix, layer_alpha, layer_w) = if let Some(idx) = layer_move {
                let spec = &def.moves[idx];
                let pose = cur_poses[idx];
                (
                    pose_to_matrix(pose, spec.origin, def.fit_scale, bounds, scale_factor),
                    if spec.animates_opacity() { pose.a } else { 1.0 },
                    if spec.animates_stroke() {
                        Some(pose.w)
                    } else {
                        None
                    },
                )
            } else {
                (TransformationMatrix::unit(), 1.0, None)
            };

            let alpha = (all_alpha * layer_alpha).clamp(0.0, 1.0);
            if alpha < 0.005 {
                continue;
            }
            if let Some(w) = layer_w
                && w < 0.01
            {
                continue;
            }

            let matrix = all_matrix.compose(layer_matrix);

            if let Some(gap_svg) = layer.moving_gap_svg {
                let gap_key = KubaiHoverStack::cached_svg_key(def.name, layer_idx, 255, cx);
                let _ = window.paint_svg(
                    paint_bounds,
                    gap_key,
                    Some(gap_svg.as_bytes()),
                    matrix,
                    surface.opacity(alpha),
                    cx,
                );
            }

            let base_color = if layer.is_light { light } else { primary };
            let final_color = base_color.opacity(alpha);

            if let (Some(w), Some(stroke_spec)) = (layer_w, layer.stroke_draw.as_ref())
                && w < 0.995
            {
                let step =
                    ((w * STROKE_DRAW_STEPS as f32).round() as u8).clamp(1, STROKE_DRAW_STEPS - 1);
                let dynamic_bytes = build_stroke_step_svg(stroke_spec, step);
                let cache_key = KubaiHoverStack::cached_svg_key(def.name, layer_idx, step, cx);
                let _ = window.paint_svg(
                    paint_bounds,
                    cache_key,
                    Some(&dynamic_bytes),
                    matrix,
                    final_color,
                    cx,
                );
                continue;
            }

            let cache_key = KubaiHoverStack::cached_svg_key(def.name, layer_idx, 0, cx);
            let _ = window.paint_svg(
                paint_bounds,
                cache_key,
                Some(layer.static_svg.as_bytes()),
                matrix,
                final_color,
                cx,
            );
        }

        match needs_next_frame {
            NextAnimFrame::Immediate => {
                window.request_animation_frame();
            }
            NextAnimFrame::After(delay) => {
                let state_weak = std::rc::Rc::downgrade(&state_rc);
                window
                    .spawn(cx, async move |cx| {
                        cx.background_executor().timer(delay).await;
                        if let Some(rc) = state_weak.upgrade() {
                            rc.borrow_mut().pause_wake_scheduled = false;
                            let _ = cx.update(|window, _| {
                                window.refresh();
                            });
                        }
                    })
                    .detach();
            }
            NextAnimFrame::None => {}
        }
    }
}
