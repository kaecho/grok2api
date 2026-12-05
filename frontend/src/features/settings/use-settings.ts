import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import {
  checkProviderBuildVersion,
  getSettings,
  updateSettings,
  type SettingsConfigDTO,
  type SettingsSnapshotDTO,
} from "@/features/settings/settings-api";
import { settingsSchema, toSettingsDTO, toSettingsForm, type SettingsForm } from "@/features/settings/settings-model";

export function useSettings() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: getSettings });
  const form = useForm<SettingsForm>({ resolver: zodResolver(settingsSchema) });
  const lastSyncedRevisionRef = useRef<string | null>(null);

  const updateMutation = useMutation({
    mutationFn: (config: SettingsForm) => updateSettings(settingsQuery.data?.revision ?? "0", toSettingsDTO(config)),
    onSuccess: (snapshot) => {
      lastSyncedRevisionRef.current = snapshot.revision;
      queryClient.setQueryData(["settings"], snapshot);
      void queryClient.invalidateQueries({ queryKey: ["system-info"] });
      form.reset(toSettingsForm(snapshot.config));
      toast.success(t("settings.saved"));
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : t("errors.generic")),
  });

  const checkProviderBuildMutation = useMutation({
    mutationFn: (options?: { apply?: boolean }) => checkProviderBuildVersion(options),
    onSuccess: (result) => {
      const previous = queryClient.getQueryData<SettingsSnapshotDTO>(["settings"]);
      let updatedConfig: SettingsConfigDTO | null = null;
      if (previous) {
        const nextConfig: SettingsConfigDTO = result.applied
          ? {
              ...previous.config,
              providerBuild: {
                ...previous.config.providerBuild,
                clientVersion: result.providerBuild.clientVersion,
                userAgent: result.providerBuild.userAgent,
                autoSyncClientVersion: result.providerBuild.autoSyncClientVersion,
              },
            }
          : previous.config;
        if (result.applied) {
          updatedConfig = nextConfig;
        }
        queryClient.setQueryData<SettingsSnapshotDTO>(["settings"], {
          ...previous,
          config: nextConfig,
          upstreamProviderBuild: result.upstreamProviderBuild,
        });
      }

      if (result.applied && updatedConfig) {
        const nextForm = toSettingsForm(updatedConfig);
        if (form.formState.isDirty) {
          form.reset(nextForm, { keepDirtyValues: true });
        } else {
          form.reset(nextForm);
        }
        void queryClient.invalidateQueries({ queryKey: ["settings"] });
      }

      if (result.upstreamProviderBuild.status === "error") {
        toast.error(
          result.upstreamProviderBuild.error
            ? t("settings.provider.checkUpstreamFailedWithReason", { error: result.upstreamProviderBuild.error })
            : t("settings.provider.checkUpstreamFailed"),
        );
        return;
      }

      if (result.applied) {
        toast.success(t("settings.provider.checkUpstreamApplied", { version: result.providerBuild.clientVersion }));
        return;
      }

      if (result.upstreamProviderBuild.status === "ok" && result.upstreamProviderBuild.clientVersion) {
        if (result.providerBuild.clientVersion === result.upstreamProviderBuild.clientVersion) {
          toast.success(t("settings.provider.checkUpstreamUpToDate", { version: result.upstreamProviderBuild.clientVersion }));
        } else {
          toast.success(t("settings.provider.checkUpstreamFound", { version: result.upstreamProviderBuild.clientVersion }));
        }
        return;
      }

      toast.info(t("settings.provider.checkUpstreamChecked"));
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : t("errors.generic")),
  });

  useEffect(() => {
    const snapshot = settingsQuery.data;
    if (!snapshot) return;
    if (lastSyncedRevisionRef.current === null) {
      lastSyncedRevisionRef.current = snapshot.revision;
      form.reset(toSettingsForm(snapshot.config));
      return;
    }
    if (snapshot.revision !== lastSyncedRevisionRef.current) {
      lastSyncedRevisionRef.current = snapshot.revision;
      if (!form.formState.isDirty) {
        form.reset(toSettingsForm(snapshot.config));
      }
    }
  }, [form, settingsQuery.data]);

  return {
    form,
    settingsQuery,
    updateMutation,
    checkProviderBuildMutation,
    reset: () => { if (settingsQuery.data) form.reset(toSettingsForm(settingsQuery.data.config)); },
  };
}
