script_name('DialogGuard')
script_author('Aarmaaa28')
script_version('1.0.0')
script_version_number(1)
script_description('DialogGuard settings and suspicious-script unload controls.')

local imgui = require 'mimgui'
local chatPrefix = '{FFFFFF}[DialogGuard] {FF6B6B}'
local windowOpen = imgui.new.bool(false)
local protectionEnabled = imgui.new.bool(false)
local autoUnload = imgui.new.bool(true)
local blockUrls = imgui.new.bool(true)
local dialogMode = imgui.new.int(3)
local dialogAction = imgui.new.int(0)
local api

local function normalizePath(path)
  path = tostring(path):gsub('\\', '/'):gsub('^[@=]', '')
  local absolute = path:sub(1, 1) == '/'
  local parts = {}
  for part in path:gmatch('[^/]+') do
    if part == '..' then
      if #parts > 0 and parts[#parts] ~= '..' then
        table.remove(parts)
      elseif not absolute then
        parts[#parts + 1] = part
      end
    elseif part ~= '.' then
      parts[#parts + 1] = part
    end
  end
  return (absolute and '/' or '') .. table.concat(parts, '/')
end

local function refreshSettings()
  protectionEnabled[0] = api.is_enabled()
  autoUnload[0] = api.auto_unload()
  blockUrls[0] = api.block_urls()
  dialogMode[0] = api.mode()
  dialogAction[0] = api.action()
end

imgui.OnFrame(function()
  return windowOpen[0]
end, function()
  imgui.SetNextWindowSize(imgui.ImVec2(390, 0), imgui.Cond.FirstUseEver)
  imgui.Begin('DialogGuard settings', windowOpen, imgui.WindowFlags.AlwaysAutoResize)

  if imgui.Checkbox('Protection enabled', protectionEnabled) then
    api.set_enabled(protectionEnabled[0])
    dialogMode[0] = api.mode()
    protectionEnabled[0] = api.is_enabled()
  end
  if imgui.Checkbox('Unload the detected script automatically', autoUnload) then
    api.set_auto_unload(autoUnload[0])
  end
  if imgui.Checkbox('Block requests to detected URLs', blockUrls) then
    api.set_block_urls(blockUrls[0])
  end

  if imgui.ComboStr('Dialog protection', dialogMode,
      'Off\0Password only\0Sensitive dialogs\0All server dialogs\0') then
    api.set_mode(dialogMode[0])
    protectionEnabled[0] = api.is_enabled()
  end
  if imgui.ComboStr('Dialog response', dialogAction, 'Block\0Redact\0') then
    api.set_action(dialogAction[0])
  end

  imgui.TextWrapped('URLs on wearedevs.net and luaobfuscator.com (including subdomains) are ignored. Other HTTP or HTTPS URLs can trigger an alert. If automatic unloading is enabled, DialogGuard unloads only the matching script.')
  imgui.Text('Changes are saved to DialogGuard.json.')
  imgui.End()
end)

function main()
  while not rawget(_G, 'dialog_guard') do wait(250) end
  api = rawget(_G, 'dialog_guard')
  while not isSampAvailable() do wait(0) end

  sampRegisterChatCommand('dgd', function()
    refreshSettings()
    windowOpen[0] = not windowOpen[0]
  end)

  while true do
    wait(200)
    local target = api.take_unload_request()
    while target do
      local path = normalizePath(target)
      for _, loaded in ipairs(script.list()) do
        if loaded ~= script.this and not loaded.dead and normalizePath(loaded.path) == path then
          local name = loaded.name
          loaded:unload()
          sampAddChatMessage(chatPrefix .. 'Queued ' .. name .. ' for unloading after a security alert.', 0xFF6B6B)
          break
        end
      end
      target = api.take_unload_request()
    end
  end
end
