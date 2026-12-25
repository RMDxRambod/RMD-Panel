import { CheckOutlined, CopyOutlined } from '@ant-design/icons'
import { App, Button } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { copyText } from '../lib/panel'

export default function CopyButton({ text, label, name, type = 'text', disabled }: { text: string; label?: string; name?: string; type?: 'text' | 'default' | 'primary'; disabled?: boolean }) {
  const { t } = useTranslation()
  const { message } = App.useApp()
  const [done, setDone] = useState(false)
  const dest = name ?? label
  return (
    <>
    <span className="sr-only" role="status" aria-live="polite">{done ? `${t('shared.copied')}${dest ? `: ${dest}` : ''}` : ''}</span>
    <Button
      size="small"
      type={type}
      disabled={disabled || !text}
      aria-label={dest ? `${t('shared.copy')}: ${dest}` : t('shared.copy')}
      icon={done ? <CheckOutlined /> : <CopyOutlined />}
      onClick={async () => {
        if (await copyText(text)) {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        } else void message.error(t('shared.copyFailed'))
      }}
    >
      {label}
    </Button>
    </>
  )
}
