import { Alert, Button, Modal } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { SESSION_EXPIRED_EVENT, signOut } from '../api/client'

// A dead session is announced, never enforced by redirect: a background
// poll returning 401 must not throw the operator out mid-form and wipe
// unsaved input. The page stays mounted, a warning modal opens once,
// and a persistent banner remains until the operator chooses to sign
// in again (after copying anything they still need).
export default function SessionExpiredGuard() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const [expired, setExpired] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const announced = useRef(false)

  useEffect(() => {
    const onExpired = () => {
      setExpired(true)
      if (!announced.current) {
        announced.current = true
        setModalOpen(true)
      }
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired)
  }, [])

  if (!expired) return null
  const title = fa ? 'نشست شما تمام شده است' : 'Your session has ended'
  const body = fa
    ? 'از صفحه بیرون انداخته نشدید و ورودی‌های فرم حفظ شده‌اند. ذخیرهٔ تغییرات تا ورود دوباره ممکن نیست؛ هرچه لازم است همین حالا کپی کنید، بعد وارد شوید و دوباره اعمالش کنید.'
    : 'You have not been thrown out and your form input is still here. Changes cannot be saved until you sign in again; copy anything you need now, then sign in and re-apply it.'
  return (
    <>
      <Alert
        banner
        type="warning"
        showIcon
        title={title}
        description={body}
        action={
          <Button size="small" type="primary" onClick={() => void signOut()}>
            {fa ? 'ورود دوباره' : 'Sign in again'}
          </Button>
        }
      />
      <Modal
        open={modalOpen}
        title={title}
        okText={fa ? 'ورود دوباره' : 'Sign in again'}
        cancelText={fa ? 'ماندن در صفحه و کپی ورودی‌ها' : 'Stay and copy my input'}
        onOk={() => void signOut()}
        onCancel={() => setModalOpen(false)}
        maskClosable={false}
        width="min(480px, calc(100vw - 24px))"
      >
        <p>{body}</p>
      </Modal>
    </>
  )
}
