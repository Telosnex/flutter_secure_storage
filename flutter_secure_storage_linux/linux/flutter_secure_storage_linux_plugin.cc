#include "include/flutter_secure_storage_linux/flutter_secure_storage_linux_plugin.h"
#include "include/Secret.hpp"
#include "include/json.hpp"

#include <cstring>
#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>
#include <libsecret/secret.h>
#include <sys/utsname.h>

#include <string>
#include <utility>
#include <vector>

#define flutter_secure_storage_linux_plugin(obj)                                     \
  (G_TYPE_CHECK_INSTANCE_CAST((obj), flutter_secure_storage_linux_plugin_get_type(), \
                              FlutterSecureStorageLinuxPlugin))

struct _FlutterSecureStorageLinuxPlugin
{
  GObject parent_instance;
};

G_DEFINE_TYPE(FlutterSecureStorageLinuxPlugin, flutter_secure_storage_linux_plugin,
              g_object_get_type())

// Threading
//
// Method calls arrive on the GTK thread. Any libsecret call can block it: each
// one is a D-Bus round trip, and with a locked keyring warmupKeyring() waits
// in secret_service_unlock_sync() until the user answers the unlock dialog.
// Flutter 3.50's Wayland renderer runs engine tasks on the GTK thread while it
// waits for the first frame, so a blocking read there kept the window from
// appearing until the dialog was answered.
//
// So the GTK thread only copies the arguments and queues the request. A single
// worker thread runs the requests one at a time, in the order they arrived.
// Reads, writes and deletes therefore take effect in the order Dart sent them,
// as before, and "ask to unlock at most once per process" still holds: later
// requests wait behind the one showing the dialog and then see its outcome.
// The worker does not touch Flutter objects. It fills in an Outcome, and the
// GTK thread turns that into the response and sends it.
namespace {

// Leaked on purpose. The worker can still be inside libsecret when the process
// exits; a static object's destructor would free this under it.
SecretStorage &keyring()
{
  static SecretStorage *storage = new SecretStorage();
  return *storage;
}

// The result of one request, in plain C++ so the worker can build it.
struct Outcome
{
  enum class Kind
  {
    kNull,
    kString,
    kBool,
    kMap,
    kError,
    kNotImplemented,
  };

  Kind kind = Kind::kNull;
  std::string string_value;
  bool bool_value = false;
  std::vector<std::pair<std::string, std::string>> map_value;
  std::string error_code;
  std::string error_message;

  static Outcome Null() { return Outcome(); }

  static Outcome String(std::string value)
  {
    Outcome outcome;
    outcome.kind = Kind::kString;
    outcome.string_value = std::move(value);
    return outcome;
  }

  static Outcome Bool(bool value)
  {
    Outcome outcome;
    outcome.kind = Kind::kBool;
    outcome.bool_value = value;
    return outcome;
  }

  static Outcome Error(const char *code, const char *message)
  {
    Outcome outcome;
    outcome.kind = Kind::kError;
    outcome.error_code = code;
    // The codec needs valid UTF-8; libsecret and D-Bus messages may not be.
    g_autofree gchar *safe =
        g_utf8_make_valid(message == nullptr ? "" : message, -1);
    outcome.error_message = safe;
    return outcome;
  }
};

// One method call. Created and destroyed on the GTK thread; between
// those, only the worker uses it.
struct Request
{
  // Held until the response is sent, so that the call stays valid even if
  // the plugin or its channel goes away first. Only used on the GTK thread.
  FlMethodCall *method_call;
  std::string method;
  bool has_key = false;
  std::string key;
  bool has_value = false;
  std::string value;
  Outcome outcome;

  explicit Request(FlMethodCall *call)
      : method_call(FL_METHOD_CALL(g_object_ref(call))),
        method(fl_method_call_get_name(call)) {}
  ~Request() { g_object_unref(method_call); }
  Request(const Request &) = delete;
  Request &operator=(const Request &) = delete;

  // Whether the request may change what is stored. Only these are waited
  // for when the plugin is disposed.
  bool changesStorage() const
  {
    return method == "write" || method == "delete" || method == "deleteAll";
  }
};

// Copies a string argument. A missing, null or non-string value counts as
// absent, as fl_value_get_string() would have returned nullptr for it.
bool copyStringArg(FlValue *args, const char *name, std::string *out)
{
  FlValue *value = fl_value_lookup_string(args, name);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_STRING)
  {
    return false;
  }
  *out = fl_value_get_string(value);
  return true;
}

// Runs a request against the keyring. Called on the worker thread (or on the
// GTK thread when the worker could not be started). Blocks while libsecret
// does, including while an unlock dialog is open.
Outcome runRequest(const Request &request)
{
  const char *method = request.method.c_str();
  const char *key = request.has_key ? request.key.c_str() : nullptr;
  const char *value = request.has_value ? request.value.c_str() : nullptr;

  try
  {
    if (strcmp(method, "write") == 0)
    {
      if (!key || !value)
      {
        return Outcome::Error("Bad arguments", "Key or Value was null");
      }
      keyring().addItem(key, value);
      return Outcome::Null();
    }
    if (strcmp(method, "read") == 0)
    {
      if (!key)
      {
        return Outcome::Error("Bad arguments", "Key is null");
      }
      std::string result = keyring().getItem(key);
      if (result.empty())
      {
        return Outcome::Null();
      }
      return Outcome::String(std::move(result));
    }
    if (strcmp(method, "readAll") == 0)
    {
      nlohmann::json data = keyring().readFromKeyring();
      Outcome outcome;
      outcome.kind = Outcome::Kind::kMap;
      for (auto each : data.items())
      {
        outcome.map_value.emplace_back(each.key(), std::string(each.value()));
      }
      return outcome;
    }
    if (strcmp(method, "delete") == 0)
    {
      if (!key)
      {
        return Outcome::Error("Bad arguments", "Key is null");
      }
      keyring().deleteItem(key);
      return Outcome::Null();
    }
    if (strcmp(method, "deleteAll") == 0)
    {
      keyring().deleteKeyring();
      return Outcome::Null();
    }
    if (strcmp(method, "containsKey") == 0)
    {
      if (!key)
      {
        return Outcome::Error("Bad arguments", "Key is null");
      }
      nlohmann::json data = keyring().readFromKeyring();
      return Outcome::Bool(data.contains(key));
    }
    Outcome outcome;
    outcome.kind = Outcome::Kind::kNotImplemented;
    return outcome;
  }
  catch (const gchar *e)
  {
    const bool is_locked = (strcmp(e, "KeyringLocked") == 0);
    Outcome outcome =
        Outcome::Error(is_locked ? "KeyringLocked" : "Libsecret error", e);
    g_warning("libsecret_error: %s", outcome.error_message.c_str());
    return outcome;
  }
  catch (const LibsecretError &e)
  {
    Outcome outcome = Outcome::Error(e.code(), e.what());
    g_warning("libsecret_error: %s", outcome.error_message.c_str());
    return outcome;
  }
  catch (const std::exception &e)
  {
    return Outcome::Error("StorageError", e.what());
  }
  catch (...)
  {
    // Nothing may escape the worker thread: that would terminate the app.
    return Outcome::Error("StorageError", "Unknown error");
  }
}

FlMethodResponse *responseFor(const Outcome &outcome)
{
  switch (outcome.kind)
  {
  case Outcome::Kind::kNull:
    return FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
  case Outcome::Kind::kString:
  {
    g_autoptr(FlValue) result =
        fl_value_new_string(outcome.string_value.c_str());
    return FL_METHOD_RESPONSE(fl_method_success_response_new(result));
  }
  case Outcome::Kind::kBool:
  {
    g_autoptr(FlValue) result = fl_value_new_bool(outcome.bool_value);
    return FL_METHOD_RESPONSE(fl_method_success_response_new(result));
  }
  case Outcome::Kind::kMap:
  {
    g_autoptr(FlValue) result = fl_value_new_map();
    for (const auto &entry : outcome.map_value)
    {
      fl_value_set_string_take(result, entry.first.c_str(),
                               fl_value_new_string(entry.second.c_str()));
    }
    return FL_METHOD_RESPONSE(fl_method_success_response_new(result));
  }
  case Outcome::Kind::kError:
    return FL_METHOD_RESPONSE(fl_method_error_response_new(
        outcome.error_code.c_str(), outcome.error_message.c_str(), nullptr));
  case Outcome::Kind::kNotImplemented:
    break;
  }
  return FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
}

void respond(FlMethodCall *method_call, FlMethodResponse *response)
{
  g_autoptr(GError) error = nullptr;
  if (!fl_method_call_respond(method_call, response, &error))
  {
    g_warning("flutter_secure_storage: failed to send response: %s",
              error == nullptr ? "unknown error" : error->message);
  }
}

// Runs on the GTK thread (the default main context) once the worker is done.
gboolean respondOnGtkThread(gpointer user_data)
{
  Request *request = static_cast<Request *>(user_data);
  g_autoptr(FlMethodResponse) response = responseFor(request->outcome);
  respond(request->method_call, response);
  delete request;
  return G_SOURCE_REMOVE;
}

// Queued and running requests that change storage; see changesStorage().
// Statically allocated GMutex and GCond need no initialization.
GMutex pending_changes_mutex;
GCond pending_changes_cond;
guint pending_changes = 0;

void addPendingChange()
{
  g_mutex_lock(&pending_changes_mutex);
  pending_changes++;
  g_mutex_unlock(&pending_changes_mutex);
}

void finishPendingChange()
{
  g_mutex_lock(&pending_changes_mutex);
  pending_changes--;
  g_cond_broadcast(&pending_changes_cond);
  g_mutex_unlock(&pending_changes_mutex);
}

// Waits until the queued writes and deletes have run, or until the timeout.
// Bounded, because one of them may be waiting for an unlock dialog that
// nobody answers.
void waitForPendingChanges(gint64 timeout_us)
{
  const gint64 deadline = g_get_monotonic_time() + timeout_us;
  g_mutex_lock(&pending_changes_mutex);
  while (pending_changes > 0)
  {
    if (!g_cond_wait_until(&pending_changes_cond, &pending_changes_mutex,
                           deadline))
    {
      break;
    }
  }
  g_mutex_unlock(&pending_changes_mutex);
}

gpointer workerMain(gpointer data)
{
  GAsyncQueue *queue = static_cast<GAsyncQueue *>(data);
  for (;;)
  {
    Request *request = static_cast<Request *>(g_async_queue_pop(queue));
    request->outcome = runRequest(*request);
    if (request->changesStorage())
    {
      finishPendingChange();
    }
    // The default main context is the one the GTK main loop runs. If the loop
    // has already stopped (the app is quitting), the response is dropped.
    g_idle_add_full(G_PRIORITY_DEFAULT, respondOnGtkThread, request, nullptr);
  }
  return nullptr;
}

// The worker's queue, or nullptr if the worker could not be started. Shared
// by every plugin instance, like the keyring and its unlock state, and never
// freed: the worker lives until the process exits. Only used on the GTK
// thread.
GAsyncQueue *requestQueue()
{
  static GAsyncQueue *queue = nullptr;
  static bool started = false;
  if (!started)
  {
    started = true;
    GAsyncQueue *new_queue = g_async_queue_new();
    g_autoptr(GError) error = nullptr;
    GThread *thread =
        g_thread_try_new("secure-storage", workerMain, new_queue, &error);
    if (thread == nullptr)
    {
      g_warning("flutter_secure_storage: could not start the worker thread, "
                "running keyring calls on the GTK thread: %s",
                error == nullptr ? "unknown error" : error->message);
      g_async_queue_unref(new_queue);
    }
    else
    {
      g_thread_unref(thread);
      queue = new_queue;
    }
  }
  return queue;
}

} // namespace

// Called on the GTK thread when a method call is received from Flutter.
static void flutter_secure_storage_linux_plugin_handle_method_call(
    FlutterSecureStorageLinuxPlugin *self, FlMethodCall *method_call)
{
  FlValue *args = fl_method_call_get_args(method_call);
  if (fl_value_get_type(args) != FL_VALUE_TYPE_MAP)
  {
    g_autoptr(FlMethodResponse) response = FL_METHOD_RESPONSE(
        fl_method_error_response_new("Bad arguments",
                                     "args given to function is not a map",
                                     nullptr));
    respond(method_call, response);
    return;
  }

  Request *request = new Request(method_call);
  request->has_key = copyStringArg(args, "key", &request->key);
  request->has_value = copyStringArg(args, "value", &request->value);

  GAsyncQueue *queue = requestQueue();
  if (queue == nullptr)
  {
    request->outcome = runRequest(*request);
    respondOnGtkThread(request);
    return;
  }

  if (request->changesStorage())
  {
    addPendingChange();
  }
  g_async_queue_push(queue, request);
}

static void flutter_secure_storage_linux_plugin_dispose(GObject *object)
{
  // Usually the app is quitting. Before, a write that Flutter had handed over
  // was finished before the GTK thread moved on; give the queued ones a
  // moment to finish before the process can exit.
  waitForPendingChanges(2 * G_USEC_PER_SEC);
  G_OBJECT_CLASS(flutter_secure_storage_linux_plugin_parent_class)->dispose(object);
}

static void flutter_secure_storage_linux_plugin_class_init(
    FlutterSecureStorageLinuxPluginClass *klass)
{
  G_OBJECT_CLASS(klass)->dispose = flutter_secure_storage_linux_plugin_dispose;
}

static void
flutter_secure_storage_linux_plugin_init(FlutterSecureStorageLinuxPlugin *self) {}

static void method_call_cb(FlMethodChannel *channel, FlMethodCall *method_call,
                           gpointer user_data)
{
  FlutterSecureStorageLinuxPlugin *plugin = flutter_secure_storage_linux_plugin(user_data);
  flutter_secure_storage_linux_plugin_handle_method_call(plugin, method_call);
}

void flutter_secure_storage_linux_plugin_register_with_registrar(
    FlPluginRegistrar *registrar)
{
  FlutterSecureStorageLinuxPlugin *plugin = flutter_secure_storage_linux_plugin(
      g_object_new(flutter_secure_storage_linux_plugin_get_type(), nullptr));

  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  g_autoptr(FlMethodChannel) channel = fl_method_channel_new(
      fl_plugin_registrar_get_messenger(registrar),
      "plugins.it_nomads.com/flutter_secure_storage", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      channel, method_call_cb, g_object_ref(plugin), g_object_unref);

  // Configure the shared keyring once. Another engine registering later must
  // not change it while the worker may be using it; the values are the same
  // anyway.
  static bool keyring_configured = false;
  if (!keyring_configured)
  {
    keyring_configured = true;
    g_autofree gchar *label =
        g_strdup_printf("%s/FlutterSecureStorage", APPLICATION_ID);
    g_autofree gchar *account =
        g_strdup_printf("%s.secureStorage", APPLICATION_ID);
    keyring().setLabel(label);
    keyring().addAttribute("account", account);
  }
  g_object_unref(plugin);
}
