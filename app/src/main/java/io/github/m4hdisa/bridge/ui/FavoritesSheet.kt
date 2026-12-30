package io.github.m4hdisa.bridge.ui

import android.text.format.DateUtils
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.m4hdisa.bridge.AppModel
import io.github.m4hdisa.bridge.Favorite
import io.github.m4hdisa.bridge.R
import io.github.m4hdisa.bridge.Ways

/**
 * The starred exits (Favorite), from the star in Home's header: connect straight to one, rename it, delete it.
 * A public exit or a config of the user's connects to that very exit; a free way connects with the settings it had.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FavoritesSheet(model: AppModel, onConnect: (Favorite) -> Unit, onClose: () -> Unit) {
    var renaming by remember { mutableStateOf<Favorite?>(null) }
    val list = model.favorites
    ModalBottomSheet(onDismissRequest = onClose, containerColor = Bridge.popover) {
        Column(Modifier.padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            Text(stringResource(R.string.favorites), style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(bottom = 4.dp))
            if (list.isEmpty()) {
                Text(stringResource(R.string.favorites_empty), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 8.dp))
                Text(stringResource(R.string.fav_way_hint), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp))
                return@Column
            }
            LazyColumn(Modifier.fillMaxWidth().heightIn(max = 520.dp)) {
                items(list, key = { it.id }) { fav ->
                    FavoriteRow(fav, onConnect = { onConnect(fav) }, onRename = { renaming = fav }, onDelete = { model.deleteFavorite(fav.id) })
                    HorizontalDivider(color = Bridge.border)
                }
                item {
                    Text(stringResource(R.string.fav_way_hint), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 10.dp))
                }
            }
        }
    }
    val editing = renaming ?: return
    var name by remember(editing.id) { mutableStateOf(editing.name) }
    AlertDialog(
        onDismissRequest = { renaming = null },
        containerColor = Bridge.popover,
        title = { Text(stringResource(R.string.fav_rename)) },
        text = {
            OutlinedTextField(
                name, { name = it.take(80) }, Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.fav_name)) }, singleLine = true,
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = Bridge.brand, unfocusedBorderColor = Bridge.input, cursorColor = Bridge.brand),
            )
        },
        confirmButton = {
            TextButton({
                model.renameFavorite(editing.id, name)
                renaming = null
            }) { Text(stringResource(R.string.fav_name_save), color = Bridge.brand) }
        },
        dismissButton = { TextButton({ renaming = null }) { Text(stringResource(R.string.cancel), color = Bridge.mutedForeground) } },
    )
}

@Composable
private fun FavoriteRow(fav: Favorite, onConnect: () -> Unit, onRename: () -> Unit, onDelete: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.width(30.dp), contentAlignment = Alignment.Center) {
                val way = Ways.kindOf(fav.way)
                when {
                    fav.country != null -> FlagIcon(fav.country, width = 24.dp)
                    way != null -> WayMark(way, 22.dp)
                    else -> Icon(Icons.Globe, null, Modifier.size(20.dp), tint = Bridge.mutedForeground)
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(fav.name.ifBlank { fav.ip ?: "?" }, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                val kind = stringResource(
                    when (fav.kind) {
                        Favorite.Kind.Pool -> R.string.fav_kind_pool
                        Favorite.Kind.Config -> R.string.fav_kind_config
                        Favorite.Kind.Way -> R.string.fav_kind_way
                    },
                )
                Text(kind, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                val ago = if (fav.savedAt > 0) DateUtils.getRelativeTimeSpanString(fav.savedAt, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString() else ""
                Text(
                    stringResource(R.string.fav_details, "⁦${fav.ip ?: "?"}⁩", fav.score?.let { "$it/100" } ?: "?", ago),
                    style = MaterialTheme.typography.bodySmall.copy(color = Bridge.mutedForeground),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                // Starred long ago: its address and score may no longer be what the exit has now.
                if (fav.isStale(System.currentTimeMillis())) {
                    Text(stringResource(R.string.fav_stale), style = MaterialTheme.typography.bodySmall.copy(color = Bridge.warning), maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            PrimaryButton(stringResource(R.string.fav_connect), onConnect, Modifier.weight(1f), icon = Icons.Power, height = 36.dp)
            IconAction(Icons.Pencil, stringResource(R.string.fav_rename), onRename)
            IconAction(Icons.Trash2, stringResource(R.string.fav_delete), onDelete, tint = Bridge.destructive)
        }
    }
}
