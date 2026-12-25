import { InputNumber, Space, Switch, Typography } from 'antd'
import { useEffect, useId, useRef, useState } from 'react'
import { localeNumberProps } from '../lib/locale'
import { capStored, capToggle, capType, initCap, type CapDraft } from '../lib/panelModels'

// A cap with an "Unlimited" switch (volume, user cap, duration…).
// The switch and the typed number are separate draft state (see
// lib/panelModels): clearing the number never flips the switch on
// and never restores the old number, typing a number turns the
// switch off, and while the switch is on the number field is hidden
// instead of sitting there disabled with a stale value. The wire
// value is 0 only when the switch is on; an empty draft emits null
// so the parent can block saving instead of storing "unlimited".
// Fields the backend requires positive (Manual duration) pass
// allowUnlimited={false}: no switch, and empty/zero is an error
// with a visible message and aria-invalid, not a silent lifetime.
export default function CapInput({
  value,
  onChange,
  fa,
  unit,
  ariaLabel,
  unlimitedLabel,
  integer = false,
  max,
  allowUnlimited = true,
}: {
  value?: number | null
  onChange?: (stored: number | null) => void
  fa: boolean
  unit?: string
  ariaLabel: string
  // Switch caption; defaults to Unlimited/نامحدود (duration fields
  // pass Lifetime/مادام‌العمر).
  unlimitedLabel?: string
  integer?: boolean
  max?: number
  allowUnlimited?: boolean
}) {
  const [draft, setDraft] = useState<CapDraft>(() =>
    allowUnlimited ? initCap(value) : { unlimited: false, value: value ?? null, lastValue: value ?? null },
  )
  // Re-seed only when the parent value changes from outside (a chip,
  // a server reseed, another reseller opened) — never echo our own
  // emit back over what the admin is typing.
  const emitted = useRef<number | null | undefined>(value)
  useEffect(() => {
    if (value !== emitted.current) {
      emitted.current = value
      setDraft(
        allowUnlimited
          ? initCap(value)
          : { unlimited: false, value: value ?? null, lastValue: value ?? null },
      )
    }
  }, [value, allowUnlimited])
  const apply = (next: CapDraft) => {
    setDraft(next)
    const stored = capStored(next)
    emitted.current = stored
    onChange?.(stored)
  }
  const label = unlimitedLabel ?? (fa ? 'نامحدود' : 'Unlimited')
  const invalid = !draft.unlimited && capStored(draft) === null
  const errorId = useId()
  const errorText = allowUnlimited
    ? fa
      ? 'عدد را وارد کنید یا «نامحدود» را روشن کنید؛ خالی یعنی نامحدود نیست.'
      : 'Enter a number or turn on Unlimited; empty does not mean unlimited.'
    : fa
      ? 'این مقدار باید بیشتر از صفر باشد؛ خالی یا صفر ذخیره نمی‌شود.'
      : 'This value must be greater than zero; empty or zero is not saved.'
  return (
    <div>
      {allowUnlimited && (
        <Space size={8} style={{ marginBottom: draft.unlimited ? 0 : 8 }}>
          <Switch
            checked={draft.unlimited}
            onChange={(v) => apply(capToggle(draft, v))}
            aria-label={`${ariaLabel}: ${label}`}
          />
          {/* The caption toggles too — a dead label next to a switch
              reads as broken. tabIndex -1: the switch itself is the
              one keyboard stop. */}
          <button
            type="button"
            tabIndex={-1}
            onClick={() => apply(capToggle(draft, !draft.unlimited))}
            style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer', font: 'inherit', color: 'inherit' }}
          >
            <Typography.Text>{label}</Typography.Text>
          </button>
        </Space>
      )}
      {!draft.unlimited && (
        <>
          <InputNumber
            value={draft.value}
            min={0}
            max={max}
            step={integer ? 1 : undefined}
            precision={integer ? 0 : undefined}
            status={invalid ? 'error' : undefined}
            addonAfter={unit}
            style={{ width: '100%' }}
            {...localeNumberProps(fa)}
            onChange={(v) => apply(capType(draft, typeof v === 'number' ? v : null))}
            aria-label={ariaLabel}
            aria-invalid={invalid || undefined}
            aria-describedby={invalid ? errorId : undefined}
          />
          {invalid && (
            <div id={errorId} role="alert" style={{ marginTop: 4 }}>
              <Typography.Text type="danger" style={{ fontSize: 12 }}>
                {errorText}
              </Typography.Text>
            </div>
          )}
        </>
      )}
    </div>
  )
}
