import { InputNumber, Space, Switch, Typography } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { capStored, capToggle, capType, initCap, type CapDraft } from '../lib/panelModels'

// A cap with an "Unlimited" switch (volume, user cap, duration…).
// The switch and the typed number are separate draft state (see
// lib/panelModels): clearing the number never flips the switch on
// and never restores the old number, typing a number turns the
// switch off, and while the switch is on the number field is hidden
// instead of sitting there disabled with a stale value. The wire
// value is 0 only when the switch is on; an empty draft emits null
// so the parent can block saving instead of storing "unlimited".
export default function CapInput({
  value,
  onChange,
  fa,
  unit,
  ariaLabel,
  unlimitedLabel,
  integer = false,
  max,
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
}) {
  const [draft, setDraft] = useState<CapDraft>(() => initCap(value))
  // Re-seed only when the parent value changes from outside (a chip,
  // a server reseed, another reseller opened) — never echo our own
  // emit back over what the admin is typing.
  const emitted = useRef<number | null | undefined>(value)
  useEffect(() => {
    if (value !== emitted.current) {
      emitted.current = value
      setDraft(initCap(value))
    }
  }, [value])
  const apply = (next: CapDraft) => {
    setDraft(next)
    const stored = capStored(next)
    emitted.current = stored
    onChange?.(stored)
  }
  const label = unlimitedLabel ?? (fa ? 'نامحدود' : 'Unlimited')
  return (
    <div>
      <Space size={8} style={{ marginBottom: draft.unlimited ? 0 : 8 }}>
        <Switch
          checked={draft.unlimited}
          onChange={(v) => apply(capToggle(draft, v))}
          aria-label={`${ariaLabel}: ${label}`}
        />
        <Typography.Text>{label}</Typography.Text>
      </Space>
      {!draft.unlimited && (
        <InputNumber
          value={draft.value}
          min={0}
          max={max}
          step={integer ? 1 : undefined}
          precision={integer ? 0 : undefined}
          status={capStored(draft) === null ? 'error' : undefined}
          addonAfter={unit}
          style={{ width: '100%' }}
          onChange={(v) => apply(capType(draft, typeof v === 'number' ? v : null))}
          aria-label={ariaLabel}
        />
      )}
    </div>
  )
}
