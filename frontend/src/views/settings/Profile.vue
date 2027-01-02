<template>
  <div class="row">
    <div class="column">
      <form class="card" @submit="updateSettings">
        <div class="card-title">
          <h2>{{ t("settings.profileSettings") }}</h2>
        </div>

        <div class="card-content">
          <p>
            <input type="checkbox" name="hideDotfiles" v-model="hideDotfiles" />
            {{ t("settings.hideDotfiles") }}
          </p>
          <p>
            <input type="checkbox" name="singleClick" v-model="singleClick" />
            {{ t("settings.singleClick") }}
          </p>
          <p>
            <input
              type="checkbox"
              name="redirectAfterCopyMove"
              v-model="redirectAfterCopyMove"
            />
            {{ t("settings.redirectAfterCopyMove") }}
          </p>
          <p>
            <input type="checkbox" name="dateFormat" v-model="dateFormat" />
            {{ t("settings.setDateFormat") }}
          </p>
          <h3>{{ t("settings.language") }}</h3>
          <languages
            class="input input--block"
            v-model:locale="locale"
          ></languages>

          <h3>{{ t("settings.aceEditorTheme") }}</h3>
          <AceEditorTheme
            class="input input--block"
            v-model:aceEditorTheme="aceEditorTheme"
            id="aceTheme"
          ></AceEditorTheme>
        </div>

        <div class="card-action">
          <input
            class="button button--flat"
            type="submit"
            name="submitProfile"
            :value="t('buttons.update')"
          />
        </div>
      </form>
    </div>

    <div v-if="!noAuth" class="column">
      <form
        class="card"
        v-if="!authStore.user?.lockPassword"
        @submit="updatePassword"
      >
        <div class="card-title">
          <h2>{{ t("settings.changePassword") }}</h2>
        </div>

        <div class="card-content">
          <input
            :class="passwordClass"
            type="password"
            :placeholder="t('settings.newPassword')"
            v-model="password"
            name="password"
          />
          <input
            :class="passwordClass"
            type="password"
            :placeholder="t('settings.newPasswordConfirm')"
            v-model="passwordConf"
            name="passwordConf"
          />
          <input
            v-if="isCurrentPasswordRequired"
            :class="passwordClass"
            type="password"
            :placeholder="t('settings.currentPassword')"
            v-model="currentPassword"
            name="current_password"
            autocomplete="current-password"
          />
        </div>

        <div class="card-action">
          <input
            class="button button--flat"
            type="submit"
            name="submitPassword"
            :value="t('buttons.update')"
          />
        </div>
      </form>

      <div class="card">
        <div class="card-title">
          <h2>{{ t("settings.qrLoginTitle") }}</h2>
        </div>

        <div class="card-content">
          <p>{{ t("settings.qrLoginHelp") }}</p>
          <div v-if="qrPayload" class="qr-login">
            <qrcode-vue :value="qrPayload" :size="220" level="M"></qrcode-vue>
            <p>{{ t("settings.qrLoginExpiresIn", { time: qrCountdown }) }}</p>
          </div>
          <p v-else-if="qrExpired">{{ t("settings.qrLoginExpired") }}</p>
        </div>

        <div class="card-action">
          <button
            v-if="qrPayload"
            class="button button--flat"
            type="button"
            :disabled="qrBusy"
            @click="cancelQrLogin"
          >
            {{ t("buttons.cancel") }}
          </button>
          <button
            class="button button--flat"
            type="button"
            :disabled="qrBusy"
            @click="generateQrLogin"
          >
            {{
              qrPayload || qrExpired
                ? t("settings.qrLoginGenerateAnother")
                : t("settings.qrLoginButton")
            }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { useAuthStore } from "@/stores/auth";
import { useLayoutStore } from "@/stores/layout";
import { users as api } from "@/api";
import AceEditorTheme from "@/components/settings/AceEditorTheme.vue";
import Languages from "@/components/settings/Languages.vue";
import { computed, inject, onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import QrcodeVue from "qrcode.vue";
import { authMethod, noAuth } from "@/utils/constants";
import {
  buildQRLoginPayload,
  cancelQRLoginCode,
  createQRLoginCode,
} from "@/api/qrlogin";

const layoutStore = useLayoutStore();
const authStore = useAuthStore();
const { t } = useI18n();

const $showSuccess = inject<IToastSuccess>("$showSuccess")!;
const $showError = inject<IToastError>("$showError")!;

const password = ref<string>("");
const passwordConf = ref<string>("");
const currentPassword = ref<string>("");
const isCurrentPasswordRequired = ref<boolean>(false);
const hideDotfiles = ref<boolean>(false);
const singleClick = ref<boolean>(false);
const redirectAfterCopyMove = ref<boolean>(false);
const dateFormat = ref<boolean>(false);
const locale = ref<string>("");
const aceEditorTheme = ref<string>("");

// Login por QR Code: payload só com código descartável (nunca senha/JWT).
const qrPayload = ref<string>("");
const qrExpired = ref<boolean>(false);
const qrBusy = ref<boolean>(false);
const qrRemainingSeconds = ref<number>(0);
let qrTimer: number | undefined;

const qrCountdown = computed(() => {
  const total = Math.max(0, qrRemainingSeconds.value);
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  return `${minutes}:${String(seconds).padStart(2, "0")}`;
});

const stopQrTimer = () => {
  if (qrTimer !== undefined) {
    window.clearInterval(qrTimer);
    qrTimer = undefined;
  }
};

const generateQrLogin = async () => {
  qrBusy.value = true;
  try {
    const created = await createQRLoginCode();
    qrPayload.value = buildQRLoginPayload(
      window.location.origin,
      created.username,
      created.code
    );
    qrExpired.value = false;
    const expiresAtMs = Date.parse(created.expiresAt);
    const tick = () => {
      qrRemainingSeconds.value = Math.ceil((expiresAtMs - Date.now()) / 1000);
      if (qrRemainingSeconds.value <= 0) {
        stopQrTimer();
        qrPayload.value = "";
        qrExpired.value = true;
      }
    };
    stopQrTimer();
    tick();
    qrTimer = window.setInterval(tick, 250);
  } catch (e: any) {
    $showError(e);
  } finally {
    qrBusy.value = false;
  }
};

const cancelQrLogin = async () => {
  qrBusy.value = true;
  try {
    await cancelQRLoginCode();
    stopQrTimer();
    qrPayload.value = "";
    qrExpired.value = false;
    $showSuccess(t("settings.qrLoginCancelled"));
  } catch (e: any) {
    $showError(e);
  } finally {
    qrBusy.value = false;
  }
};

onUnmounted(() => {
  stopQrTimer();
  // Saiu da tela com código vivo: cancela pra não ficar QR válido à toa.
  if (qrPayload.value) {
    void cancelQRLoginCode().catch(() => undefined);
  }
});

const passwordClass = computed(() => {
  const baseClass = "input input--block";

  if (password.value === "" && passwordConf.value === "") {
    return baseClass;
  }

  if (password.value === passwordConf.value) {
    return `${baseClass} input--green`;
  }

  return `${baseClass} input--red`;
});

onMounted(async () => {
  layoutStore.loading = true;
  if (authStore.user === null) return false;
  locale.value = authStore.user.locale;
  hideDotfiles.value = authStore.user.hideDotfiles;
  singleClick.value = authStore.user.singleClick;
  redirectAfterCopyMove.value = authStore.user.redirectAfterCopyMove;
  dateFormat.value = authStore.user.dateFormat;
  aceEditorTheme.value = authStore.user.aceEditorTheme;
  layoutStore.loading = false;
  isCurrentPasswordRequired.value = authMethod == "json";

  return true;
});

const updatePassword = async (event: Event) => {
  event.preventDefault();

  if (
    password.value !== passwordConf.value ||
    password.value === "" ||
    currentPassword.value === "" ||
    authStore.user === null
  ) {
    return;
  }

  try {
    const data = {
      ...authStore.user,
      id: authStore.user.id,
      password: password.value,
    };
    await api.update(data, ["password"], currentPassword.value);
    authStore.updateUser(data);
    $showSuccess(t("settings.passwordUpdated"));
  } catch (e: any) {
    $showError(e);
  } finally {
    password.value = passwordConf.value = "";
  }
};
const updateSettings = async (event: Event) => {
  event.preventDefault();

  try {
    if (authStore.user === null) throw new Error("User is not set!");

    const data = {
      ...authStore.user,
      id: authStore.user.id,
      locale: locale.value,
      hideDotfiles: hideDotfiles.value,
      singleClick: singleClick.value,
      redirectAfterCopyMove: redirectAfterCopyMove.value,
      dateFormat: dateFormat.value,
      aceEditorTheme: aceEditorTheme.value,
    };

    await api.update(data, [
      "locale",
      "hideDotfiles",
      "singleClick",
      "redirectAfterCopyMove",
      "dateFormat",
      "aceEditorTheme",
    ]);
    authStore.updateUser(data);
    $showSuccess(t("settings.settingsUpdated"));
  } catch (err) {
    if (err instanceof Error) {
      $showError(err);
    }
  }
};
</script>

<style scoped>
.qr-login {
  text-align: center;
}

.qr-login :deep(canvas),
.qr-login :deep(svg) {
  background: #fff;
  padding: 0.75rem;
  border-radius: 0.5rem;
}
</style>
