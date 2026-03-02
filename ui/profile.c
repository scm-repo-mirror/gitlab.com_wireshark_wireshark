/* profile.c
 * Storage of profile information
 * Stig Bjorlykke <stig@bjorlykke.org>, 2008
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <string.h>
#include <errno.h>

#include <glib.h>

#include <epan/prefs.h>
#include <epan/prefs-int.h>

#include <wsutil/filesystem.h>
#include <wsutil/file_util.h>

#include "profile.h"
#include "ui/recent.h"
#include "ui/ui_prefs.h"


 // Use a settings file in case we ever want to include an author, description,
 // URL, etc.
#define PROFILE_SETTINGS_FILENAME "profile_settings"
#define AUTO_SWITCH_FILTER_KEY "auto_switch_filter"

static GList *edited_profiles;

GList * profile_get_list(void) {
    return g_list_first(edited_profiles);
}

static void load_profile_settings(profile_def *profile, const char* app_env_var_prefix);

//Since the preferences have no module name in the string
//this will always be checking the preference name without
//the module name, but the "deprecated" hook was the only
//way to get that effect.
static pref_t*
profile_deprecated_settings(module_t* module, const char* name, void* private_data)
{
    profile_def* profile = (profile_def*)private_data;

    //Ensure it's the correct module
    if (profile->prefs_module != module)
        return NULL;

    if (strcmp(name, AUTO_SWITCH_FILTER_KEY) == 0) {
        return prefs_find_preference(module, AUTO_SWITCH_FILTER_KEY);
    }

    return NULL;
}

static GList *
add_profile_entry(GList *fl, const char *profilename, const char *reference,
        bool is_global, const char* auto_switch_filter)
{
    profile_def *profile;

    profile = g_new0(profile_def, 1);
    profile->name = g_strdup(profilename);
    profile->reference = g_strdup(reference);
    profile->is_global = is_global;
    //Initially have the auto switch filter setting empty, so when it's populated,
    //it looks like a change and not the default value
    profile->auto_switch_filter = "";

    profile->pref_module_name = g_strdup_printf("%s_%sprofile", profile->name, is_global ? "global_" : "");
    char* title_suffix = is_global ? " (Global)" : " (Personal)";

    //The first profile is always the "Default" and shouldn't have a suffix
    if (g_list_length(fl) == 0)
        title_suffix = "";
    profile->pref_title = g_strdup_printf("%s Profile%s", profile->name, title_suffix);
    //Cleanup any potential invalid characters in the module name
    for (char* p = profile->pref_module_name; *p; p++) {
        if (!g_ascii_isalnum(*p)) {
            *p = '_';
        }
        else if (g_ascii_isupper(*p)) {
            *p = g_ascii_tolower(*p);
        }
    }

    profile->prefs_module = ui_prefs_register_module(profile->pref_module_name, profile->pref_title,
            "Profile Preferences", "Preferences specific to this profile.",
            NULL, profile_deprecated_settings);
    prefs_set_module_effect_flags(profile->prefs_module, PREF_EFFECT_NO_PREFIX|PREF_EFFECT_DISSECTION);

    prefs_register_string_preference(profile->prefs_module, AUTO_SWITCH_FILTER_KEY, "Auto Switch Filter Key",
        "Automatically switch to this profile if this display filter matches", (const char**)&profile->auto_switch_filter);

    //Now that the preference is registered, set the value
    pref_t* pref = prefs_find_preference(profile->prefs_module, AUTO_SWITCH_FILTER_KEY);
    if (pref != NULL)
        profile->prefs_module->prefs_changed_flags |= prefs_set_string_value(pref, auto_switch_filter ? auto_switch_filter : "", pref_current);

    return g_list_append(fl, profile);
}

GList*
profile_add_profile(const char* name, const char* expression, bool is_global, const char* auto_switch_filter)
{
    edited_profiles = add_profile_entry(edited_profiles, name, expression, is_global, auto_switch_filter);

    return g_list_last(edited_profiles);
}

static void
remove_profile_entry(profile_def* profile)
{
    ui_prefs_deregister_module(profile->prefs_module);
    g_free(profile->name);
    g_free(profile->reference);
    g_free(profile->pref_module_name);
    g_free(profile->pref_title);
    g_free(profile);
}

void
profile_init(const char* app_env_var_prefix)
{
    WS_DIR        *dir;             /* scanned directory */
    WS_DIRENT     *file;            /* current file */
    const char    *name;
    GList         *local_profiles = NULL;
    GList         *global_profiles = NULL;
    GList         *iter, *item;
    char          *profiles_dir, *filename;

    /* Default entry */
    item = profile_add_profile(DEFAULT_PROFILE, DEFAULT_PROFILE, false, "");
    load_profile_settings((profile_def *)item->data, app_env_var_prefix);

    /* Local (user) profiles */
    profiles_dir = get_profiles_dir(app_env_var_prefix);
    if ((dir = ws_dir_open(profiles_dir, 0, NULL)) != NULL) {
        while ((file = ws_dir_read_name(dir)) != NULL) {
            name = ws_dir_get_name(file);
            filename = ws_strdup_printf ("%s%s%s", profiles_dir, G_DIR_SEPARATOR_S, name);

            if (test_for_directory(filename) == EISDIR) {
                local_profiles = g_list_prepend(local_profiles, g_strdup(name));
            }
            g_free (filename);
        }
        ws_dir_close (dir);
    }
    g_free(profiles_dir);

    local_profiles = g_list_sort(local_profiles, (GCompareFunc)g_ascii_strcasecmp);
    for (iter = g_list_first(local_profiles); iter; iter = g_list_next(iter)) {
        name = (char *)iter->data;
        item = profile_add_profile(name, name, false, "");
        load_profile_settings((profile_def *)item->data, app_env_var_prefix);
    }
    g_list_free_full(local_profiles, g_free);

    /* Global profiles */
    profiles_dir = get_global_profiles_dir(app_env_var_prefix);
    if ((dir = ws_dir_open(profiles_dir, 0, NULL)) != NULL) {
        while ((file = ws_dir_read_name(dir)) != NULL) {
            name = ws_dir_get_name(file);
            filename = ws_strdup_printf ("%s%s%s", profiles_dir, G_DIR_SEPARATOR_S, name);

            if (test_for_directory(filename) == EISDIR) {
                global_profiles = g_list_prepend(global_profiles, g_strdup(name));
            }
            g_free (filename);
        }
        ws_dir_close (dir);
    }
    g_free(profiles_dir);

    global_profiles = g_list_sort(global_profiles, (GCompareFunc)g_ascii_strcasecmp);
    for (iter = g_list_first(global_profiles); iter; iter = g_list_next(iter)) {
        name = (char *)iter->data;
        item = profile_add_profile(name, name, true, "");
        load_profile_settings((profile_def *)item->data, app_env_var_prefix);
    }
    g_list_free_full(global_profiles, g_free);
}

bool profile_delete_current(const char* app_env_var_prefix, char** err_info) {
    const char *name = get_profile_name();
    char        *pf_dir_path;

    if (profile_exists(app_env_var_prefix, name, false) && strcmp (name, DEFAULT_PROFILE) != 0) {
        if (delete_persconffile_profile(app_env_var_prefix, name, &pf_dir_path) == -1) {
            *err_info = g_strdup_printf("Can't delete profile directory\n\"%s\":\n%s.",
                    pf_dir_path, g_strerror(errno));

            g_free(pf_dir_path);
        } else {
            return true;
        }

        //Remove the profile from the list
        GList* item = edited_profiles;
        while (item != NULL) {
            profile_def* profile = (profile_def*)item->data;
            if (strcmp(profile->name, name) == 0) {
                edited_profiles = g_list_remove(edited_profiles, profile);
                remove_profile_entry(profile);
                break;
    }
            item = g_list_next(item);
        }
    }
    return false;
}

void profile_empty_list(void)
{
    GList** flpp = &edited_profiles;

    while (*flpp) {
        GList* first = g_list_first(*flpp);
        profile_def* profile = first->data;
        remove_profile_entry(profile);
        *flpp = g_list_remove_link(*flpp, first);
        g_list_free_1(first);
    }

    edited_profiles = NULL;
}

static char *get_profile_settings_path(const char *profile_name, bool is_global, const char* app_env_var_prefix) {
    char *profile_settings_path;
    char *profile_dir = get_profile_dir(app_env_var_prefix, profile_name, is_global);
    profile_settings_path = g_build_filename(profile_dir, PROFILE_SETTINGS_FILENAME, NULL);
    g_free(profile_dir);

    return profile_settings_path;
}

static void load_profile_settings(profile_def *profile, const char* app_env_var_prefix)
{
    char *profile_settings_path = get_profile_settings_path(profile->name, profile->is_global, app_env_var_prefix);
    FILE *fp;

    if ((fp = ws_fopen(profile_settings_path, "r")) != NULL) {
        read_prefs_file(profile_settings_path, fp, ui_prefs_read_pref, profile);
        fclose(fp);
    }
    g_free(profile_settings_path);
}

bool profile_save_settings(const char* name, const char* app_env_var_prefix, const char* app_name, char** err_info)
{
    profile_def* profile = NULL;

    GList *fl1 = profile_get_list();
    while (fl1) {
        if (strcmp(((profile_def*)fl1->data)->name, name) == 0) {
            profile = (profile_def*)fl1->data;
            break;
        }
        fl1 = g_list_next(fl1);
    }

    //Didn't find the profile
    if (profile == NULL) {
        *err_info = g_strdup_printf("Can't find profile %s\n.", name);
        return false;
    }

    char *profile_settings_path = get_profile_settings_path(profile->name, false, app_env_var_prefix);
    FILE *fp;


    if ((fp = ws_fopen(profile_settings_path, "w")) == NULL) {
        *err_info = g_strdup_printf("Can't open recent file\n\"%s\": %s.", profile_settings_path,
            g_strerror(errno));
        g_free(profile_settings_path);
        return false;
    }
    g_free(profile_settings_path);

    fprintf(fp, "# \"%s\" profile settings file for %s " VERSION ". Edit with care.\n",
            profile->name, app_name);

    ui_prefs_write_pref_arg_t pref_args;
    pref_args.pf = fp;
    ui_prefs_write_module(profile->prefs_module, &pref_args);

    fclose(fp);
    return true;
}
